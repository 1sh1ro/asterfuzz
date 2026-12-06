"""Syscall table: numbers, per-argument value models, and the active op set.

This is the port of Hydra's `src/combined/SyscallMutator.{hpp,cpp}` +
`Constants.cpp`. Hydra's central idea, kept verbatim here: *an argument is
never a raw int chosen by chance*. Each argument carries a small model of
what values are meaningful for it, and both the generator (`gen_args`) and
the mutator (`havoc_arg`) draw from that model. That is why Hydra's syscalls
look plausible enough to reach deep kernel paths instead of bouncing off
EBADF at instruction one.

Argument kinds, and what each one means:

    FD_FILE   index into the program's live *file* descriptors
    FD_DIR    index into the program's live *directory* descriptors
    FD_ANY    any live descriptor, file or directory
    DIRFD     AT_FDCWD, or occasionally a live directory descriptor: the
              base of an `*at` path, which is not interchangeable with a
              data descriptor (see Generator._operand)
    PATH      a path bound to a file object known to the symbolic state
    PATH_EXIST mostly an existing name, sometimes a fresh one (openat only)
    PATH_NEW  a path the symbolic state believes does not exist yet
    LEN       a byte count in [0, 2*PAGE]
    OFF       a byte offset in [0, 2*PAGE]
    MODE      a POSIX mode, drawn as a 12-bit selector over the twelve
              permission bits (Hydra's `get_mode(selector)` trick)
    FLAGS     a bitmask over a named flag list
    TABLE     one of a fixed list of constants
    UID       one of the run's two roles
    TIMES     a (sec, nsec) pair from a small interesting-value table
    BUF       a pointer to the executor's scratch buffer
    CONST     a fixed value, not mutated

The numbers below are NOT x86-64's. They are read out of
`kernel/core/src/syscall/arch/x86.rs`, which is the table this Asterinas
build actually dispatches from, and it is the i386 table:

    write = 1     (x86-64 says 64)      openat   = 257  (x86-64 says 56)
    close = 3     (x86-64 says 57)      mkdirat  = 258  (x86-64 says 34)
    lseek = 8     (x86-64 says 62)      unlinkat = 263  (x86-64 says 35)
    getdents64 = 217 (x86-64 says 61)   setuid   = 105  (x86-64 says 146)

That is not a guess. The whole userspace on this machine is built to match:
`/usr/include/x86_64-linux-gnu/asm/unistd_64.h` here defines `__NR_write 1`
and `__NR_openat 257`, so a static glibc's `__write_nocancel` is literally
`mov $0x1,%eax; syscall`. Issuing the x86-64 number 64 to this kernel returns
-2, and 56 returns -22, which is how a test-case reader that "opens the
workload disk with openat(56)" dies silently before printing anything.

`generic.rs` is a third table again (a canonical, architecture-independent
layout: umount=39, mount=40, truncate=45) and is what arm/riscv/loongarch
dispatch from. Reading numbers from it produces a table that is wrong on this
target in a way that costs a full debugging session to notice, because
`getpid`, `mmap`, `read` and `write` happen to agree between it and x86.rs
while every filesystem call does not.

Only syscalls this table dispatches appear here. Note what is missing: there
is no `fstat` (i386 folded it into `fstatat`=262) and no plain `access`
(`faccessat`=269 / `faccessat2`=439 are what exist). `chmod`, `chown`,
`lchown`, `mkdir`, `unlink`, `rename`, `link`, `symlink`, `utimes` and `creat`
*are* all present at their i386 numbers (90, 92, 94, 83, 87, 82, 86, 88, 235,
85) and the `*at` variants duplicate them; the `*at` forms are kept because
`dirfd` is a second, independently mutable argument and `AT_REMOVEDIR` /
`AT_SYMLINK_NOFOLLOW` are flags worth flipping.
"""

PAGE = 4096
MAX_LEN = 2 * PAGE

# AT_FDCWD. A property of the call convention rather than of any one syscall,
# but every `*at` op needs it, so it lives here next to the tables it is drawn
# from. sysexec.c carries its own copy for the same reason.
AT_FDCWD = -100

# --- syscall numbers, as dispatched by this Asterinas build -------------------
# From `kernel/core/src/syscall/arch/x86.rs`. NOT x86-64's numbering; see the
# module docstring for the evidence and for what it costs to get this wrong.
NR = {
    # data
    "read": 0, "write": 1, "pread64": 17, "pwrite64": 18,
    "readv": 19, "writev": 20, "preadv": 295, "pwritev": 296,
    "lseek": 8, "sendfile": 40, "ftruncate": 77, "truncate": 76,
    "fallocate": 285, "fsync": 74, "fdatasync": 75,
    "getdents64": 217, "getdents": 78, "preadv2": 327, "pwritev2": 328,
    # names
    "openat": 257, "close": 3, "open": 2, "creat": 85,
    "mkdirat": 258, "mknodat": 259, "unlinkat": 263, "renameat": 264,
    "linkat": 265, "symlinkat": 266, "readlinkat": 267, "readlink": 89,
    "mkdir": 83, "unlink": 87, "rmdir": 84, "rename": 82, "link": 86,
    "symlink": 88, "mknod": 133,
    # metadata
    "fchmod": 91, "fchmodat": 268, "fchmodat2": 452, "chmod": 90,
    "fchown": 93, "fchownat": 260, "chown": 92, "lchown": 94,
    "utimensat": 280, "futimesat": 261, "utimes": 235, "utime": 132,
    "statx": 332, "fstatat": 262, "faccessat": 269, "faccessat2": 439,
    "stat": 4, "fstat": 5, "lstat": 6, "statfs": 137, "fstatfs": 138,
    "access": 21, "fadvise64": 221, "close_range": 436,
    "flock": 73, "fcntl": 72, "ioctl": 16, "dup": 32, "dup2": 33,
    "dup3": 292,
    "inotify_init": 253, "inotify_add_watch": 254, "inotify_rm_watch": 255,
    "inotify_init1": 294,
    # the raw injector: numbers with no glibc wrapper, reached directly
    # (the syz_raw escape hatch). ioprio_get 252 is in the dispatch table
    # and absent from glibc; move_mount 429 / listmount 458 are newer than
    # this box's glibc headers. The template issues them as-is.
    "ioprio_get": 252, "move_mount": 429, "listmount": 458,
    "chdir": 80, "fchdir": 81, "getcwd": 79,
    # xattr
    "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190,
    "getxattr": 191, "lgetxattr": 192, "fgetxattr": 193,
    "listxattr": 194, "llistxattr": 195, "flistxattr": 196,
    "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199,
    # role switching
    "setuid": 105, "setgid": 106, "setreuid": 113, "setregid": 114,
    "setresuid": 117, "setresgid": 119,
    "getuid": 102, "geteuid": 107, "getgid": 104, "getegid": 108,
    "getresuid": 118, "getresgid": 120,
    # whole-filesystem
    "sync": 162, "syncfs": 306, "renameat2": 316,
    # `mount` is deliberately NOT in NR: it is the engine's entry call, not
    # a call the runner's programs make -- the runner's init script mounts
    # the image before the program runs. NR is the registry of calls a
    # program may contain, and every name in it must have a model handler
    # and a number on both Linux and LKL.
}

# --- flag vocabularies -------------------------------------------------------
O_FLAGS = [
    ("O_WRONLY", 0o1), ("O_RDWR", 0o2), ("O_CREAT", 0o100), ("O_EXCL", 0o200),
    ("O_TRUNC", 0o1000), ("O_APPEND", 0o2000), ("O_NONBLOCK", 0o4000),
    ("O_DSYNC", 0o10000), ("O_DIRECT", 0o40000), ("O_LARGEFILE", 0o100000),
    ("O_DIRECTORY", 0o200000), ("O_NOFOLLOW", 0o400000),
    ("O_NOATIME", 0o1000000), ("O_CLOEXEC", 0o2000000), ("O_SYNC", 0o4010000),
    ("O_PATH", 0o10000000),
]
AT_FLAGS = [
    ("AT_SYMLINK_NOFOLLOW", 0x100), ("AT_REMOVEDIR", 0x200),
    ("AT_SYMLINK_FOLLOW", 0x400), ("AT_EMPTY_PATH", 0x1000),
    ("AT_NO_AUTOMOUNT", 0x800),
]
# AT_REMOVEDIR belongs to unlinkat and to nothing else. Its value, 0x200, is a
# perfectly ordinary bit across the rest of the *at namespace, so a call that
# draws from the general table picks it up as though it meant something else --
# and `fchmodat`, `fchownat`, `linkat` and `statx` all reject it with EINVAL
# before they touch the path at all. Those four draw from this table instead,
# which is the general one minus that bit.
AT_FLAGS_NO_RM = [t for t in AT_FLAGS if t[0] != "AT_REMOVEDIR"]
# renameat2's flags argument has its own tiny namespace, and it is NOT the AT_*
# namespace. The kernel accepts only these bits, and every other value is
# EINVAL. Drawing from AT_FLAGS here hands the generator values like
# AT_REMOVEDIR (0x200), which the kernel rejects outright -- so the program
# tests the flag check instead of the rename.
#
# RENAME_EXCHANGE is included: ext2 rejecting it is a kernel defect (#4126),
# not a fact the model should treat as correct. The model predicts Linux's
# swap, so the errno matrix can report the guest's EINVAL as a divergence.
RENAME_FLAGS = [
    ("RENAME_NOREPLACE", 1), ("RENAME_EXCHANGE", 2),
    ("RENAME_WHITEOUT", 4), ("RENAME_WHITEOUT|RENAME_EXCHANGE", 6),
]
MKNOD_MODE = [("S_IFREG", 0o100000), ("S_IFIFO", 0o010000), ("S_IFCHR", 0o020000)]
WHENCE = [("SEEK_SET", 0), ("SEEK_CUR", 1), ("SEEK_END", 2),
          ("SEEK_DATA", 3), ("SEEK_HOLE", 4)]
ACCESS_MODE = [("F_OK", 0), ("X_OK", 1), ("W_OK", 2), ("R_OK", 4)]
FALLOC_MODE = [("KEEP_SIZE", 1), ("PUNCH_HOLE", 2), ("NO_HIDE_STALE", 4),
               ("COLLAPSE_RANGE", 8), ("ZERO_RANGE", 0x10),
               ("INSERT_RANGE", 0x40)]
# utimensat's flags word is a bitflags over exactly two bits, and every other
# value is EINVAL before the path is touched. UTIME_NOW and UTIME_OMIT look
# like flags and are not: they are timespec nsec values, reached through the
# TIMES operand rather than this one. Drawing them here made the call fail in
# argument validation every single time, which reaches no filesystem code.
UTIME_FLAGS = [("AT_SYMLINK_NOFOLLOW", 0x100), ("AT_EMPTY_PATH", 0x1000)]
# faccessat2 has its own flag namespace too: AT_EACCESS (0x200) and
# AT_EMPTY_PATH (0x1000) alongside AT_SYMLINK_NOFOLLOW. Drawing from the
# general AT_FLAGS table hands it AT_REMOVEDIR, whose value is numerically
# 0x200 -- an alias for AT_EACCESS, so it happens to be accepted -- but also
# AT_SYMLINK_FOLLOW and AT_NO_AUTOMOUNT, which are EINVAL.
FACCESSAT2_FLAGS = [("AT_EACCESS", 0x200), ("AT_SYMLINK_NOFOLLOW", 0x100),
                    ("AT_EMPTY_PATH", 0x1000)]
# setxattr's flags argument is not a length. It is a choice between "replace
# whatever is there" (0), "fail if it exists" (XATTR_CREATE) and "fail if it
# does not" (XATTR_REPLACE) -- and the third is invalid on a filesystem that
# has no attributes at all, which is a distinct and reachable path.
XATTR_FLAGS = [("none", 0), ("XATTR_CREATE", 1), ("XATTR_REPLACE", 2)]

# inotify_add_watch's mask: the events a watch can ask for (InotifyEvents
# bits in vfs/notify/inotify.rs). All are legal alone; MASK_ADD (0x80000000)
# plus MASK_CREATE (0x1000000) together is the EINVAL the kernel checks
# before touching the path, so the pair stays reachable as a draw.
INOTIFY_EVENTS = [
    ("ACCESS", 0x1), ("MODIFY", 0x2), ("ATTRIB", 0x4), ("CLOSE_WRITE", 0x8),
    ("CLOSE_NOWRITE", 0x10), ("OPEN", 0x20), ("MOVED_FROM", 0x40),
    ("MOVED_TO", 0x80), ("CREATE", 0x100), ("DELETE", 0x200),
    ("DELETE_SELF", 0x400), ("MOVE_SELF", 0x800),
    ("ISDIR", 0x40000000),
]
INOTIFY_MASK = INOTIFY_EVENTS + [
    ("MASK_ADD", 0x80000000),
    ("MASK_CREATE|MASK_ADD", 0x8000000 | 0x100 | 0x80000000),
    ("ONDIREVERY", 0x4000000),
]

# fcntl lock types (fcntl.rs: F_RDLCK 1, F_WRLCK 2, F_UNLCK 3; getlk rejects
# UNLOCK outright, which is why it stays a draw).
FLOCK_TYPE = [("F_RDLCK", 1), ("F_WRLCK", 2), ("F_UNLCK", 3)]

# The lock commands the struct-flock template draws its cmd from.
FCNTL_LOCK_CMDS = [("F_GETLK", 5), ("F_SETLK", 6), ("F_SETLKW", 7)]

# mount's flags argument: the MS_* switches the kernel accepts for a
# filesystem mount. The set is the committed engine table's 0x9ff, which
# includes MS_REMOUNT (0x20) and MS_MANDLOCK (0x40) -- the two bits between
# MS_SYNCHRONOUS and MS_DIRSYNC.
MOUNT_FLAGS = [
    ("MS_RDONLY", 0x1), ("MS_NOSUID", 0x2), ("MS_NODEV", 0x4),
    ("MS_NOEXEC", 0x8), ("MS_SYNCHRONOUS", 0x10), ("MS_REMOUNT", 0x20),
    ("MS_MANDLOCK", 0x40), ("MS_DIRSYNC", 0x80), ("MS_NOSYMFOLLOW", 0x100),
    ("MS_BIND", 0x800),
]

# fcntl's command word (fcntl.rs: F_GETFD 1, F_SETFD 2, F_GETFL 3, F_SETFL 4,
# F_GETLK 5, F_SETLK 6, F_SETLKW 7). One syscall, several commands:
FCNTL_CMDS = [("F_GETFD", 1), ("F_SETFD", 2), ("F_GETFL", 3), ("F_SETFL", 4),
              ("F_GETLK", 5), ("F_SETLK", 6), ("F_SETLKW", 7)]

# close_range's flags word: two independent bits.
CLOSE_RANGE_FLAGS = [("CLOSE_RANGE_UNSHARE", 0x2), ("CLOSE_RANGE_CLOEXEC", 0x4)]

# fadvise64's advice is an enum with six values, not a bitmask: NORMAL|RANDOM
# is not two advices, it is a number the kernel does not know.
FADVISE = [("POSIX_FADV_NORMAL", 0), ("POSIX_FADV_RANDOM", 1),
           ("POSIX_FADV_SEQUENTIAL", 2), ("POSIX_FADV_WILLNEED", 3),
           ("POSIX_FADV_DONTNEED", 4), ("POSIX_FADV_NOREUSE", 5)]

# inotify_init1's two independent bits.
INOTIFY_INIT_FLAGS = [("IN_NONBLOCK", 0x800), ("IN_CLOEXEC", 0x80000)]

# Tables whose entries are alternatives and must be drawn one at a time, as
# the value itself. A bit-gate cannot express these: OR-ing two fcntl
# commands produces a number that is no command at all.

# The twelve permission bits Hydra selects over (`mode_options[12]` upstream).
MODE_BITS = [0o4000, 0o2000, 0o1000, 0o400, 0o200, 0o100,
             0o040, 0o020, 0o010, 0o004, 0o002, 0o001]

# xattr namespaces: `user.` is the only one an unprivileged process may write,
# and the privileged ones are exactly where a permission check is easy to get
# wrong, so both halves stay in the vocabulary.
XATTR_PREFIXES = ["user.", "trusted.", "security.", "system.", "btrfs."]
XATTR_REAL = ["user.comment", "user.foo", "security.selinux", "security.ima",
              "system.posix_acl_access", "system.posix_acl_default",
              "trusted.overlay.opaque", "trusted.overlay.redirect"]

ROLES = (0, 1000)
# uid_t is unsigned; 2**31 is where a signed i32 cast turns a legitimate id
# into "leave unchanged". #4106 is only reachable if a program can name such
# an id, so keep the boundary and a concrete value in the UID pool. They are
# not ordinary roles: keep them out of ROLES so the generator still starts
# most programs as root or uid 1000.
HIGH_UIDS = (2 ** 31, 2508031800, 2 ** 32 - 1, 2 ** 63 - 1)

# Interesting timestamps. The 2**31 boundary is where signed/unsigned
# confusion in a timespec conversion shows up, and UTIME_OMIT/UTIME_NOW are
# where a kernel that forgets to validate the flag pair diverges from Linux.
TIMES = [(0, 0), (1, 0), (2**31 - 1, 0), (2**31, 0), (2**32 - 1, 0),
         (0, 2**31 - 1), (0, 2**32 - 1)]


def mode_from_selector(sel: int) -> int:
    """Hydra's `get_mode`: a 12-bit selector over the twelve permission bits."""
    m = 0
    for i in range(12):
        if sel & (1 << i):
            m |= MODE_BITS[i]
    return m


# --- argument specs ----------------------------------------------------------
# `table` names a vocabulary above; `cond` is the name of another argument
# whose bits gate whether this one is passed at all (e.g. openat's mode only
# matters when O_CREAT is set).
class ArgSpec:
    __slots__ = ("name", "kind", "table", "value")

    def __init__(self, name, kind, table=None, value=None):
        self.name = name
        self.kind = kind
        self.table = table
        self.value = value

    def __repr__(self):
        return f"ArgSpec({self.name}:{self.kind})"


_TABLES = {
    "O_FLAGS": O_FLAGS, "AT_FLAGS": AT_FLAGS,
    "AT_FLAGS_NO_RM": AT_FLAGS_NO_RM, "RENAME_FLAGS": RENAME_FLAGS,
    "WHENCE": WHENCE,
    "ACCESS_MODE": ACCESS_MODE, "FALLOC_MODE": FALLOC_MODE,
    "UTIME_FLAGS": UTIME_FLAGS, "MKNOD_MODE": MKNOD_MODE,
    "FACCESSAT2_FLAGS": FACCESSAT2_FLAGS,
    "XATTR_FLAGS": XATTR_FLAGS,
    "INOTIFY_MASK": INOTIFY_MASK,
    "FLOCK_TYPE": FLOCK_TYPE,
    "FCNTL_LOCK_CMDS": FCNTL_LOCK_CMDS,
    "FCNTL_CMDS": FCNTL_CMDS,
    "CLOSE_RANGE_FLAGS": CLOSE_RANGE_FLAGS,
    "FADVISE": FADVISE,
    "INOTIFY_INIT_FLAGS": INOTIFY_INIT_FLAGS,
    "MOUNT_FLAGS": MOUNT_FLAGS,
}

# Enum tables: each entry is one complete value. The mutator draws one of
# these verbatim; combining two is meaningless, and a bitmask encoding would
# silently drop every composite value (SEEK_DATA=3, F_SETLK=6).
VALUE_TABLES = {"WHENCE", "FCNTL_CMDS", "FCNTL_LOCK_CMDS", "FADVISE"}

# Tables whose entries are alternatives, not independent switches. The
# generator and the table dumper both need this, and a second copy would
# drift: `WHENCE` is one-of-N, `ACCESS_MODE` is the low two O_* bits, and
# `XATTR_FLAGS` cannot combine CREATE and REPLACE.
EXCLUSIVE_TABLES = {"WHENCE", "ACCESS_MODE", "XATTR_FLAGS"}


class SyscallSpec:
    __slots__ = ("name", "nr", "args", "ret", "role", "namespace", "note",
                 "entry", "strs")

    def __init__(self, name, args, ret="status", role=True, namespace=False,
                 note="", nr=None, entry=False, strs=None):
        self.name = name
        # Some templates share a kernel number: the fcntl_* family is one
        # syscall (72) whose second argument picks the command. The alias
        # templates carry that number explicitly instead of pretending NR
        # has an entry per command.
        self.nr = NR[name] if nr is None else nr
        self.args = args
        self.ret = ret          # fd_file | fd_dir | fd_any | count | off | status
        self.role = role        # may this op change the acting uid?
        self.namespace = namespace   # creates/removes/renames a name
        self.note = note
        # The call every program starts with, when there is one. The engine
        # boots the kernel without mounting anything, so the program's first
        # call has to be the mount: nothing after it can reach the filesystem
        # if the mount is moved or dropped.
        self.entry = entry
        # Fixed strings, one group per STR argument, in argument order. A
        # STR argument is a pointer to one of these, not a path the mutator
        # invents -- the mount's source, target and filesystem type are
        # fixed by the run, not by the program.
        self.strs = strs or []


def _sc(name, args, **kw):
    return SyscallSpec(name, args, **kw)


# --- the syscall table -------------------------------------------------------
SYSCALLS = {}


def _add(spec):
    SYSCALLS[spec.name] = spec
    return spec


# namespace operations -------------------------------------------------------
_add(_sc("mkdirat", [ArgSpec("dirfd", "DIRFD"),
                     ArgSpec("path", "PATH"),
                     ArgSpec("mode", "MODE")], namespace=True))
_add(_sc("unlinkat", [ArgSpec("dirfd", "CONST", value=-100),
                      ArgSpec("path", "PATH"),
                      ArgSpec("flags", "TABLE", table="AT_FLAGS")],
         namespace=True))
_add(_sc("renameat2", [ArgSpec("olddirfd", "DIRFD"),
                       ArgSpec("oldpath", "PATH"),
                       ArgSpec("newdirfd", "CONST", value=-100),
                       ArgSpec("newpath", "PATH"),
                       ArgSpec("flags", "TABLE", table="RENAME_FLAGS")],
         namespace=True))
_add(_sc("linkat", [ArgSpec("olddirfd", "CONST", value=-100),
                    ArgSpec("oldpath", "PATH"),
                    ArgSpec("newdirfd", "CONST", value=-100),
                    ArgSpec("newpath", "PATH_NEW"),
                    ArgSpec("flags", "TABLE", table="AT_FLAGS_NO_RM")],
         namespace=True))
_add(_sc("symlinkat", [ArgSpec("target", "PATH"),
                       ArgSpec("newdirfd", "DIRFD"),
                       ArgSpec("newpath", "PATH_NEW")], namespace=True))
_add(_sc("mknodat", [ArgSpec("dirfd", "CONST", value=-100),
                     ArgSpec("path", "PATH_NEW"),
                     ArgSpec("mode", "TABLE", table="MKNOD_MODE"),
                     ArgSpec("dev", "CONST", value=0)], namespace=True))

# The pre-*at spellings -------------------------------------------------------
# These are the same operations as their *at counterparts with AT_FDCWD baked
# in, and they are reachable on the kernel (`ci/reach.json` lists every one).
# Leaving them out of the table made them unreachable from the generator: the
# kernel implements them, the model handles several, and nothing ever issued
# one. That is a coverage hole, not a design choice -- the *at form and the
# bare form have different argument counts, so a mutation that exercises one
# never exercises the other.
_add(_sc("open", [ArgSpec("path", "PATH_EXIST"),
                  ArgSpec("flags", "FLAGS", table="O_FLAGS"),
                  ArgSpec("mode", "MODE")], ret="fd_any"))
_add(_sc("creat", [ArgSpec("path", "PATH_NEW"),
                   ArgSpec("mode", "MODE")], ret="fd_any"))
_add(_sc("mkdir", [ArgSpec("path", "PATH_NEW"), ArgSpec("mode", "MODE")],
         namespace=True))
_add(_sc("rmdir", [ArgSpec("path", "PATH")], namespace=True))
_add(_sc("unlink", [ArgSpec("path", "PATH")], namespace=True))
_add(_sc("rename", [ArgSpec("oldpath", "PATH"), ArgSpec("newpath", "PATH_NEW")],
         namespace=True))
_add(_sc("link", [ArgSpec("oldpath", "PATH"), ArgSpec("newpath", "PATH_NEW")],
         namespace=True))
_add(_sc("symlink", [ArgSpec("target", "PATH"), ArgSpec("newpath", "PATH_NEW")],
         namespace=True))
_add(_sc("readlink", [ArgSpec("path", "PATH"), ArgSpec("buf", "BUF"),
                     ArgSpec("size", "LEN")], ret="count"))
_add(_sc("mknod", [ArgSpec("path", "PATH_NEW"),
                   ArgSpec("mode", "TABLE", table="MKNOD_MODE"),
                   ArgSpec("dev", "CONST", value=0)], namespace=True))
# chdir/getcwd/umask are deliberately still out: their semantics are process
# state that the model does not carry into path resolution or creation modes
# yet (a cwd-aware `_abs` and umask application are their own change). A table
# entry without that is an op the oracle must abstain on, which reads like
# coverage while judging nothing.

# Descriptor duplication ------------------------------------------------------
# dup/dup2/dup3 are modelled: each returns a new number for an existing
# descriptor, and the replayer's by-number table already knows how to record
# one (dup2/dup3 name the target explicitly).
_add(_sc("dup", [ArgSpec("fd", "FD_ANY")], ret="fd_any"))
_add(_sc("dup2", [ArgSpec("oldfd", "FD_ANY"), ArgSpec("newfd", "LEN")],
         ret="fd_any"))
_add(_sc("dup3", [ArgSpec("oldfd", "FD_ANY"), ArgSpec("newfd", "LEN"),
                  ArgSpec("flags", "LEN")], ret="fd_any"))

# open / close ---------------------------------------------------------------
# `ret` is what the return value means. openat's is a descriptor, and which
# *kind* of descriptor depends on the flags it was called with, so track()
# decides that per-op rather than the table guessing once.
#
# The path is PATH_EXIST rather than PATH because openat is the one syscall
# that legitimately does both: it looks a name up, and with O_CREAT it makes
# one. Pinning it to either would lose half of what openat does.
_add(_sc("openat", [ArgSpec("dirfd", "DIRFD"),
                    ArgSpec("path", "PATH_EXIST"),
                    ArgSpec("flags", "FLAGS", table="O_FLAGS"),
                    ArgSpec("mode", "MODE")], ret="fd_any"))
_add(_sc("close", [ArgSpec("fd", "FD_ANY")]))

# data ------------------------------------------------------------------------
_add(_sc("read", [ArgSpec("fd", "FD_FILE"), ArgSpec("buf", "BUF"),
                  ArgSpec("count", "LEN")], ret="count"))
_add(_sc("write", [ArgSpec("fd", "FD_FILE"), ArgSpec("buf", "BUF"),
                   ArgSpec("count", "LEN")], ret="count"))
_add(_sc("readv", [ArgSpec("fd", "FD_FILE"), ArgSpec("iov", "BUF"),
                   ArgSpec("iovcnt", "IOVEC_CNT")], ret="count"))
_add(_sc("writev", [ArgSpec("fd", "FD_FILE"), ArgSpec("iov", "BUF"),
                    ArgSpec("iovcnt", "IOVEC_CNT")], ret="count"))
_add(_sc("lseek", [ArgSpec("fd", "FD_ANY"), ArgSpec("offset", "OFF"),
                   ArgSpec("whence", "TABLE", table="WHENCE")], ret="off"))
_add(_sc("pwrite64", [ArgSpec("fd", "FD_FILE"), ArgSpec("buf", "BUF"),
                      ArgSpec("count", "LEN"), ArgSpec("offset", "OFF")],
         ret="count"))
_add(_sc("pread64", [ArgSpec("fd", "FD_FILE"), ArgSpec("buf", "BUF"),
                     ArgSpec("count", "LEN"), ArgSpec("offset", "OFF")],
         ret="count"))

_add(_sc("ftruncate", [ArgSpec("fd", "FD_FILE"), ArgSpec("length", "LEN")]))
_add(_sc("truncate", [ArgSpec("path", "PATH"), ArgSpec("length", "LEN")]))
_add(_sc("fallocate", [ArgSpec("fd", "FD_FILE"), ArgSpec("mode", "TABLE",
                                                          table="FALLOC_MODE"),
                      ArgSpec("offset", "OFF"), ArgSpec("len", "LEN")]))
_add(_sc("fsync", [ArgSpec("fd", "FD_ANY")]))
_add(_sc("fdatasync", [ArgSpec("fd", "FD_ANY")]))
_add(_sc("sendfile", [ArgSpec("out_fd", "FD_FILE"), ArgSpec("in_fd", "FD_FILE"),
                      ArgSpec("offset", "OFF"), ArgSpec("count", "LEN")],
         ret="count"))
_add(_sc("getdents64", [ArgSpec("fd", "FD_DIR"), ArgSpec("dirp", "BUF"),
                        ArgSpec("count", "LEN")],
         ret="count"))
# The pre-64-bit entry point. Same shape, different dirent layout; the model
# treats both alike because the oracle judges the errno and the tree, not the
# bytes the kernel wrote into the buffer.
_add(_sc("getdents", [ArgSpec("fd", "FD_DIR"), ArgSpec("dirp", "BUF"),
                      ArgSpec("count", "LEN")],
         ret="count"))
_add(_sc("readlinkat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                        ArgSpec("buf", "BUF"), ArgSpec("bufsiz", "LEN")],
         ret="count"))

# metadata -------------------------------------------------------------------
_add(_sc("fchmod", [ArgSpec("fd", "FD_ANY"), ArgSpec("mode", "MODE")]))
_add(_sc("fchmodat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                      ArgSpec("mode", "MODE")]))
_add(_sc("fchown", [ArgSpec("fd", "FD_ANY"), ArgSpec("uid", "UID"),
                    ArgSpec("gid", "UID")]))
_add(_sc("fchownat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                      ArgSpec("uid", "UID"), ArgSpec("gid", "UID"),
                      ArgSpec("flags", "TABLE", table="AT_FLAGS_NO_RM")]))
_add(_sc("utimensat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                       ArgSpec("times", "TIMES"),
                       ArgSpec("flags", "TABLE", table="UTIME_FLAGS")]))
# statx takes five arguments, not four. The fifth is the `struct statx`
# output pointer, and omitting it meant the guest read whatever followed the
# argument array in its own frame as the destination address: EFAULT on a
# call whose path had already resolved. The buffer is 256 bytes, which is
# sizeof(struct statx).
_add(_sc("statx", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                   ArgSpec("flags", "TABLE", table="AT_FLAGS_NO_RM"),
                   ArgSpec("mask", "CONST", value=0x7ff),
                   ArgSpec("buf", "STATXBUF")], ret="count"))
_add(_sc("faccessat2", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                        ArgSpec("mode", "TABLE", table="ACCESS_MODE"),
                        ArgSpec("flags", "TABLE", table="FACCESSAT2_FLAGS")]))
# The legacy access entry points. access(2) has no dirfd and no flags;
# faccessat(2) has a dirfd but no flags word. They exist because a path
# resolved against AT_FDCWD and one resolved against a live directory
# descriptor reach different parents, and the old campaigns only ever
# exercised the AT_FDCWD half.
_add(_sc("access", [ArgSpec("path", "PATH"),
                    ArgSpec("mode", "TABLE", table="ACCESS_MODE")]))
_add(_sc("faccessat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                       ArgSpec("mode", "TABLE", table="ACCESS_MODE")]))
_add(_sc("chmod", [ArgSpec("path", "PATH"), ArgSpec("mode", "MODE")]))

# The stat family. Only statx carried a template; the legacy entries take a
# differently sized struct, so the buffer is the general one. The model
# checks the same lookup errors statx does and does not compare the returned
# bytes -- the oracle judges errno and the tree.
_add(_sc("stat", [ArgSpec("path", "PATH"), ArgSpec("buf", "BUF")]))
_add(_sc("lstat", [ArgSpec("path", "PATH"), ArgSpec("buf", "BUF")]))
_add(_sc("fstat", [ArgSpec("fd", "FD_ANY"), ArgSpec("buf", "BUF")]))
_add(_sc("fstatat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                      ArgSpec("buf", "BUF"),
                      ArgSpec("flags", "TABLE", table="AT_FLAGS_NO_RM")]))
_add(_sc("statfs", [ArgSpec("path", "PATH"), ArgSpec("buf", "BUF")]))
_add(_sc("fstatfs", [ArgSpec("fd", "FD_ANY"), ArgSpec("buf", "BUF")]))
_add(_sc("flock", [ArgSpec("fd", "FD_ANY"), ArgSpec("operation", "LEN")]))

# syz_raw: the injector itself. Six raw register words, no type knowledge --
# that is the point: it penetrates the libc wrapper layer.
# The named families stay first-class; this is the escape hatch a mutation
# can aim at any dispatched number with.
_add(_sc("ioprio_get", [ArgSpec("which", "LEN"), ArgSpec("who", "LEN")]))
_add(_sc("move_mount", [ArgSpec("from_dirfd", "LEN"), ArgSpec("from_path", "LEN"),
                        ArgSpec("to_dirfd", "LEN"), ArgSpec("to_path", "LEN"),
                        ArgSpec("flags", "LEN")]))
_add(_sc("listmount", [ArgSpec("ls_id", "LEN"), ArgSpec("buf", "BUF"),
                       ArgSpec("count", "LEN"), ArgSpec("flags", "LEN")],
                 ret="count"))

# inotify and the fcntl range-lock family ---------------------------------------
# Two syscall entry families the depth campaigns never touched: inotify
# (253/254/255/294 in x86.rs) and fcntl's lock commands (F_GETLK 5, F_SETLK 6,
# F_SETLKW 7 over a `struct flock` pointer). inotify reacts to a watch being
# set and a name being created under it, so its template pairs the calls; the
# lock family reacts to the flock struct's three fields (l_type, l_whence,
# l_start/l_len), so its template writes the struct bytes it passes. Both are
# raw-syscall shapes: sysexec issues the numbers directly.
_add(_sc("inotify_init", [], ret="fd_any"))
_add(_sc("inotify_add_watch", [ArgSpec("fd", "FD_ANY"),
                              ArgSpec("path", "PATH"),
                              ArgSpec("mask", "TABLE", table="INOTIFY_MASK")]))
_add(_sc("inotify_rm_watch", [ArgSpec("fd", "FD_ANY"),
                              ArgSpec("wd", "LEN")]))
_add(_sc("inotify_init1", [ArgSpec("flags", "TABLE",
                                  table="INOTIFY_INIT_FLAGS")], ret="fd_any"))

# Descriptor-range closing and readahead advice. close_range is the only
# way a program can drop a whole span of descriptors in one call, which is
# what makes descriptor-number reuse reachable at all; fadvise64 is the
# page-cache hint path and is judged purely on its argument validation.
_add(_sc("close_range", [ArgSpec("first", "LEN"), ArgSpec("last", "LEN"),
                         ArgSpec("flags", "TABLE", table="CLOSE_RANGE_FLAGS")]))
_add(_sc("fadvise64", [ArgSpec("fd", "FD_ANY"), ArgSpec("offset", "OFF"),
                       ArgSpec("len", "LEN"),
                       ArgSpec("advice", "TABLE", table="FADVISE")]))
# The command picks the handler, and the third argument is a pointer to
# struct flock -- the model reads l_type out of the buffer's first bytes.
_add(_sc("fcntl", [ArgSpec("fd", "FD_ANY"),
                   ArgSpec("cmd", "TABLE", table="FCNTL_CMDS"),
                   ArgSpec("arg", "BUF")], ret="count"))

# The struct-flock shape: (fd, cmd, ptr) with the program building the flock
# bytes at ptr through its own buffer variable. The buffer's first 8 bytes are
# l_type/whence interleaved on the model's terms via the FLOCK_TYPE/WHENCE
# tables the generator draws into the buffer seed — the depth campaign writes
# those bytes itself; this template makes the calls *exist* in the vocabulary.


# xattr ----------------------------------------------------------------------
# The size argument is not optional on any of these: Linux reads it from the
# fourth (fifth for set) register, and a program that omits it hands the
# kernel whatever happened to be in that register.  Omitting it made every
# xattr case in the canary store and return zero-length values.
# The attribute names a program may use. A name is a *string argument*, not
# a path: `user.foo` is what the kernel stores, and drawing a path from the
# image pool here named a file instead of an attribute. The four names cover
# the three classes the kernel treats differently -- a plain user attribute,
# the two POSIX ACL names (which the model intercepts), and a second plain
# one so a get/set pair can differ.
XATTR_NAME_ANY = "user.foo|system.posix_acl_access|system.posix_acl_default|user.bar"

_add(_sc("setxattr", [ArgSpec("path", "PATH"), ArgSpec("name", "XATTR_NAME"),
                      ArgSpec("value", "XATTR_VAL"),
                      ArgSpec("size", "LEN"),
                      ArgSpec("flags", "TABLE", table="XATTR_FLAGS")],
         strs=[[XATTR_NAME_ANY]]))
_add(_sc("lsetxattr", [ArgSpec("path", "PATH"), ArgSpec("name", "XATTR_NAME"),
                       ArgSpec("value", "XATTR_VAL"),
                       ArgSpec("size", "LEN"),
                       ArgSpec("flags", "TABLE", table="XATTR_FLAGS")],
         strs=[[XATTR_NAME_ANY]]))
_add(_sc("fsetxattr", [ArgSpec("fd", "FD_ANY"), ArgSpec("name", "XATTR_NAME"),
                       ArgSpec("value", "XATTR_VAL"), ArgSpec("size", "LEN"),
                       ArgSpec("flags", "LEN")]))
_add(_sc("getxattr", [ArgSpec("path", "PATH"), ArgSpec("name", "XATTR_NAME"),
                      ArgSpec("value", "BUF"), ArgSpec("size", "LEN")],
         ret="count", strs=[[XATTR_NAME_ANY]]))
_add(_sc("lgetxattr", [ArgSpec("path", "PATH"), ArgSpec("name", "XATTR_NAME"),
                       ArgSpec("value", "BUF"), ArgSpec("size", "LEN")],
         ret="count", strs=[[XATTR_NAME_ANY]]))
_add(_sc("fgetxattr", [ArgSpec("fd", "FD_ANY"), ArgSpec("name", "XATTR_NAME"),
                       ArgSpec("value", "BUF"), ArgSpec("size", "LEN")],
         ret="count"))
_add(_sc("listxattr", [ArgSpec("path", "PATH"), ArgSpec("list", "BUF"),
                       ArgSpec("size", "LEN")], ret="count"))
_add(_sc("llistxattr", [ArgSpec("path", "PATH"), ArgSpec("list", "BUF"),
                        ArgSpec("size", "LEN")], ret="count"))
_add(_sc("flistxattr", [ArgSpec("fd", "FD_ANY"), ArgSpec("list", "BUF"),
                        ArgSpec("size", "LEN")], ret="count"))
_add(_sc("removexattr", [ArgSpec("path", "PATH"),
                         ArgSpec("name", "XATTR_NAME")],
         strs=[[XATTR_NAME_ANY]]))
_add(_sc("lremovexattr", [ArgSpec("path", "PATH"),
                          ArgSpec("name", "XATTR_NAME")]))
_add(_sc("fremovexattr", [ArgSpec("fd", "FD_ANY"),
                          ArgSpec("name", "XATTR_NAME")]))

# Ownership and rename -------------------------------------------------------
# These have handlers in the model but were missing here, and that was not
# cosmetic.  The wire format stores a syscall number and recovers the name
# from this table, so a program calling chown came back as "syscall92": the
# model had no handler under that name, the oracle skipped the op as
# unmodelled, and the canary case that exists to check chown reported "clean"
# without ever having checked it.  Numbers and argument counts are the
# kernel's own, read off syscall/arch/x86.rs in the tree.
_add(_sc("chown", [ArgSpec("path", "PATH"), ArgSpec("uid", "UID"),
                   ArgSpec("gid", "GID")]))
_add(_sc("lchown", [ArgSpec("path", "PATH"), ArgSpec("uid", "UID"),
                    ArgSpec("gid", "GID")]))
_add(_sc("renameat", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                      ArgSpec("dirfd2", "DIRFD"), ArgSpec("path2", "PATH")]))
_add(_sc("fchmodat2", [ArgSpec("dirfd", "DIRFD"), ArgSpec("path", "PATH"),
                       ArgSpec("mode", "MODE"),
                       ArgSpec("flags", "TABLE", table="AT_FLAGS")]))
_add(_sc("syncfs", [ArgSpec("fd", "FD_ANY")]))

# role switching -------------------------------------------------------------
# Not a filesystem operation, but it is how the run reaches the
# permission checks that every one of the confirmed bugs lives behind, so it
# is a first-class member of the sequence rather than a wrapper around it.
_add(_sc("setresuid", [ArgSpec("ruid", "UID"), ArgSpec("euid", "UID"),
                       ArgSpec("suid", "UID")], role=True))
_add(_sc("setresgid", [ArgSpec("rgid", "UID"), ArgSpec("egid", "UID"),
                       ArgSpec("sgid", "UID")], role=True))
# setreuid/setregid share #4106's signed-cast failure mode; without a
# template they cannot be reached by the generator at all.
_add(_sc("setreuid", [ArgSpec("ruid", "UID"), ArgSpec("euid", "UID")],
         role=True))
_add(_sc("setregid", [ArgSpec("rgid", "UID"), ArgSpec("egid", "UID")],
         role=True))
_add(_sc("sync", []))

# The mount the engine's programs start with. The engine boots the kernel
# without mounting anything, so this call is the only way the filesystem
# becomes reachable -- which is why it is the entry and why no mutation may
# move or drop it.
#
# The three strings are fixed by the run, not by the program: the block
# device the image is attached to, the directory it is mounted on, and the
# filesystem type. A STR argument is a pointer to one of a fixed set of
# strings, so the table carries the candidates in column 7 and the mutator
# picks one of them rather than inventing a path.
_add(_sc("mount", [ArgSpec("source", "STR"),
                   ArgSpec("target", "STR"),
                   ArgSpec("fstype", "STR"),
                   ArgSpec("flags", "TABLE", table="MOUNT_FLAGS"),
                   # NULL: a random pointer here is EFAULT before the mount
                   # code runs (ramfs strndup_user's it), so the call reaches
                   # nothing. The kernel's data parameter is only read for
                   # filesystems with mount options, which none under test has.
                   ArgSpec("data", "CONST", value=0)],
         nr=165, entry=True,
         strs=[["/dev/vda"], ["/mnt"], ["ext2"]]))

# The sampling pool. Hydra keeps a `KnownSyscalls` list separate from the full
# mutator registry because some generators are broken or produce nothing
# useful; ours is weighted by how much kernel surface the op reaches, and
# keeps every namespace op because that is where the bugs have been.
KNOWN = [
    "openat", "close", "read", "write", "readv", "writev", "lseek",
    "getdents64", "readlinkat", "ftruncate", "truncate", "fallocate",
    "fsync", "fdatasync", "sendfile", "statx", "faccessat2", "flock",
    "pwrite64", "pread64",
    "mkdirat", "unlinkat", "renameat2", "linkat", "symlinkat", "mknodat",
    "fchmod", "fchmodat", "fchown", "fchownat", "utimensat",
    "setxattr", "fsetxattr", "getxattr", "fgetxattr", "listxattr",
    "removexattr", "fremovexattr",
]

# Ops whose generation can fail because a precondition is unmet (no live fd of
# the right class, no known path). Hydra's `createTarget` returns NULL and the
# caller retries; this is the same list so a caller knows to retry.
NEEDS_OPERAND = {"read", "write", "readv", "writev", "lseek", "getdents64",
                 "ftruncate", "fallocate", "sendfile", "readlinkat",
                 "fchmod", "fchown", "fsetxattr", "fgetxattr", "flistxattr",
                 "fremovexattr", "flock", "fchmodat", "fchownat",
                 "utimensat", "statx", "faccessat2"}
