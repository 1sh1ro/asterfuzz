"""Build the canary: a frozen, deterministic set of cases CI replays every run.

Two kinds of case, because the run found bugs in two different places:

  program cases   a syscall sequence, judged by L2 (errno divergence)
  image cases     a filesystem image, judged by L1 (panic during mount)

Why a hand-written set rather than a sample of the corpus.  A corpus is
selected for coverage, which makes it a moving target: it grows every
run, so a CI red/green flip means "the corpus changed", not "the kernel
changed".  A canary is written once, frozen, and re-read; its whole value is
that the same input produces the same verdict, so a flip is information.

Why these particular cases.  The 25 program cases are not random -- they are
one per (syscall family x permission situation) cell of the permission matrix,
aimed at the code the changelog says moves most: the
namespace calls, the mode/flag arguments, the role switch, and xattr.  The 10
probes are the confirmed bugs, in their minimal form, plus a control for the
image ones -- a control that does NOT panic is what makes the other four
meaningful, because "the guest booted" must be a possible outcome.

Determinism is a hard requirement, not a nicety.  There is no RNG anywhere in
this file: given the same seed image, `mkcanary.py` must produce byte-identical
outputs, or the CI diff is noise.

Usage:
    python3 tools/mkcanary.py [--out canary] [--seed /path/to/seed.img]
"""

import argparse
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

AT_FDCWD = (1 << 64) - 100
NR = {
    "read": 0, "write": 1, "close": 3, "lseek": 8, "sendfile": 40,
    "ftruncate": 77, "truncate": 76, "fallocate": 285, "fsync": 74,
    "getdents64": 217, "setuid": 105, "setgid": 106, "setresuid": 117,
    "setresgid": 119, "chmod": 90, "chown": 92, "fchown": 93, "fchmod": 91,
    "mkdir": 83, "rmdir": 84, "unlink": 87, "rename": 82, "link": 86,
    "symlink": 88, "readlink": 89, "utimes": 235,
    "openat": 257, "mkdirat": 258, "mknodat": 259, "fchownat": 260,
    "futimesat": 261, "fstatat": 262, "unlinkat": 263, "renameat": 264,
    "linkat": 265, "symlinkat": 266, "readlinkat": 267, "fchmodat": 268,
    "utimensat": 280, "statx": 332, "renameat2": 316, "faccessat2": 439,
    "fchmodat2": 452, "setxattr": 188, "getxattr": 191, "listxattr": 194,
    "removexattr": 197, "lsetxattr": 189, "lgetxattr": 192, "llistxattr": 195,
    "lremovexattr": 198, "flock": 73, "ioctl": 16, "fcntl": 72,
}

O_RDONLY, O_WRONLY, O_RDWR = 0, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 0o100, 0o200, 0o1000, 0o2000
O_NONBLOCK, O_DIRECTORY, O_NOFOLLOW = 0o4000, 0o200000, 0o400000
AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR, AT_EMPTY_PATH = 0x100, 0x200, 0x1000
FA_KEEP_SIZE, FA_PUNCH_HOLE = 0x01, 0x02
UID_ROOT, UID_USER = 0, 1000

sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import imagedelta  # noqa: E402


def _pkg():
    """Import the program/syscalls modules under whichever name is live.

    The package is `oracle/` in the repository and `asterfuzz/` once deployed
    to the fuzzing host, and this script has to run in both places: mkcanary
    is a repo tool, but CI regenerates the canary on the runner where the
    package has the deployed name.  Hard-coding either one makes the other
    half fail at import.
    """
    for name in ("oracle", "asterfuzz"):
        try:
            return __import__(name + ".program", fromlist=["x"]), \
                __import__(name + ".syscalls", fromlist=["x"])
        except ImportError:
            continue
    sys.exit("neither `oracle` nor `asterfuzz` is importable from " + ROOT)


_pm, S = _pkg()
Arg, Program, Syscall, serialize = _pm.Arg, _pm.Program, _pm.Syscall, _pm.serialize
PUCHAR = _pm.PUCHAR
LONG = _pm.LONG


class Case:
    """One canary entry under construction."""

    def __init__(self, cid, kind, domain, note):
        self.id = cid
        self.kind = kind
        self.domain = domain
        self.note = note
        self.prog = Program() if kind == "program" else None
        self.recipe = None
        self.image_note = ""

    # -- program construction sugar ---------------------------------------
    def p(self, path):
        return self.prog.new_path_str(path)

    def v(self, name=None, kind=0):
        return self.prog.new_var(name, LONG, 8, b"", kind)

    def buf(self):
        return self.prog.new_var(None, PUCHAR, S.PAGE, b"")

    def times(self, sec1, nsec1, sec2, nsec2):
        """A 32-byte `struct timespec[2]` in the program's variable area.

        utimensat takes a pointer, not two integers, so passing literals
        there would have the guest read whatever address they add up to and
        answer EFAULT -- an EFAULT the model cannot predict and that says
        nothing about the kernel.  The bytes are what both ends read, so they
        go in the variable explicitly.
        """
        raw = (struct.pack("<qq", sec1, nsec1) +
               struct.pack("<qq", sec2, nsec2))
        return self.prog.new_var(None, LONG, 32, raw)

    def call(self, name, args, ret=-1):
        self.prog.syscalls.append(Syscall(NR[name], name, args, ret_index=ret))

    def at(self, name, path, *rest, ret=-1, dirfd=True):
        """A syscall taking a dirfd and a path (openat, unlinkat, fchmodat).

        `dirfd=False` is for the calls whose first argument is the path
        itself -- truncate, chown and their relatives have no dirfd at all.
        Passing AT_FDCWD there hands the guest the pointer -100, it answers
        EFAULT before reading anything else, and the case reports "clean"
        because the model makes the same mistake.  tests/test_case_args.py
        checks every case against the kernel's own argument count.
        """
        idx = self.p(path)
        head = [Arg.lit(AT_FDCWD)] if dirfd else []
        self.call(name, head + [Arg.var(idx)] + _args(rest), ret=ret)

    def at2(self, name, path1, path2, *rest, ret=-1, dirfd=True):
        """A syscall taking two paths (renameat, linkat, symlinkat).

        symlinkat's first string is the link *target*, not a path the kernel
        resolves, so it goes through the same helper -- it just is not
        registered in var_paths, which is why it uses new_str directly.  It
        also takes no dirfd: the kernel reads (target, linkpath, flags).

        The *at pair that do take dirfds take two of them, one per path, so
        they need both here or the second path lands in the wrong slot.
        """
        i1 = self.prog.new_str(path1)
        i2 = self.p(path2)
        head = [Arg.lit(AT_FDCWD)] if dirfd else []
        self.call(name, head + [Arg.var(i1), Arg.var(i2)] + _args(rest),
                  ret=ret)

    def at2_dir(self, name, path1, path2, *rest, ret=-1):
        """renameat/linkat: (olddirfd, oldpath, newdirfd, newpath, ...)."""
        i1 = self.prog.new_str(path1)
        i2 = self.p(path2)
        self.call(name, [Arg.lit(AT_FDCWD), Arg.var(i1),
                         Arg.lit(AT_FDCWD), Arg.var(i2)] + _args(rest),
                  ret=ret)

    def symlinkat(self, target, linkpath, ret=-1):
        """symlinkat is (target, dirfd, linkpath): the dirfd sits in the
        middle, between the two strings, which is not where any of the other
        *at calls put it.  The target is the link's destination string and not
        a path the kernel resolves, so it is not registered in var_paths.
        """
        i1 = self.prog.new_str(target)
        i2 = self.p(linkpath)
        self.call("symlinkat", [Arg.var(i1), Arg.lit(AT_FDCWD),
                                Arg.var(i2)], ret=ret)

    def blob(self):
        b = serialize(self.prog)
        b += b"\x00" * ((4096 - len(b) % 4096) % 4096)
        return b


def L(v):
    return Arg.lit(v)


def V(i):
    return Arg.var(i)


def _args(rest):
    """Literals and prebuilt Args are equally acceptable call arguments."""
    return [a if isinstance(a, Arg) else Arg.lit(a) for a in rest]


# ---------------------------------------------------------------------------
# 25 program cases: one per (family x permission situation) cell
# ---------------------------------------------------------------------------

def program_cases():
    out = []

    # -- 1-4: open + basic lifecycle, across the mode ladder ----------------
    c = Case("c01-open-rw", "program", "namespace",
             "open O_RDWR on an owned 0644 file, then close")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_rw", O_RDWR, 0o644, ret=fd)
    c.call("close", [V(fd)])
    out.append(c)

    c = Case("c02-open-ro-then-write", "program", "permission",
             "O_RDONLY fd then write: EBADF from the fd, not EACCES from the inode")
    fd = c.v("fd", 1)
    b = c.buf()
    c.at("openat", "d1/a_rw", O_RDONLY, 0, ret=fd)
    c.call("write", [V(fd), V(b), L(64)])
    c.call("close", [V(fd)])
    out.append(c)

    c = Case("c03-open-mode0-as-user", "program", "permission",
             "mode-0 file opened by a non-owner must be refused")
    c.at("openat", "d1/a_none", O_RDONLY, 0)
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("openat", "d1/a_none", O_RDONLY, 0)
    c.call("setresuid", [L(UID_ROOT), L(UID_ROOT), L(UID_ROOT)])
    out.append(c)

    c = Case("c04-open-o-wronly-trunc", "program", "flags",
             "O_WRONLY|O_TRUNC on a read-only file")
    c.at("openat", "d1/a_ro", O_WRONLY | O_TRUNC, 0)
    out.append(c)

    # -- 5-8: truncation -----------------------------------------------------
    c = Case("c05-truncate-grow", "program", "size",
             "truncate up on an owned file must succeed")
    c.at("truncate", "d1/a_rw", 8192, dirfd=False)
    out.append(c)

    c = Case("c06-ftruncate-negative", "program", "size",
             "negative length is EINVAL")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_rw", O_RDWR, 0, ret=fd)
    c.call("ftruncate", [V(fd), L((1 << 64) - 4096)])
    c.call("close", [V(fd)])
    out.append(c)

    c = Case("c07-truncate-dir", "program", "type",
             "truncate on a directory is EISDIR")
    c.at("truncate", "d1", 0, dirfd=False)
    out.append(c)

    c = Case("c08-truncate-held-fd-after-chmod", "program", "permission",
             "held-fd rule: access is fixed at open, chmod afterwards is inert")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_ro", O_RDONLY, 0, ret=fd)
    c.at("fchmodat", "d1/a_ro", 0)
    c.call("close", [V(fd)])
    out.append(c)

    # -- 9-12: directory / namespace ----------------------------------------
    c = Case("c09-mkdir-then-rmdir", "program", "namespace",
             "create a directory and remove it again")
    c.at("mkdirat", "d1/newdir", 0o755)
    c.at("unlinkat", "d1/newdir", AT_REMOVEDIR)
    out.append(c)

    c = Case("c10-rmdir-nonempty", "program", "namespace",
             "ENOTEMPTY, not ENOENT, on a populated directory")
    c.at("unlinkat", "d1", AT_REMOVEDIR)
    out.append(c)

    c = Case("c11-unlink-setgid-dir-as-user", "program", "permission",
             "setgid directory denies a non-owner the unlink")
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("unlinkat", "d1/a_other", 0)
    c.call("setresuid", [L(UID_ROOT), L(UID_ROOT), L(UID_ROOT)])
    out.append(c)

    c = Case("c12-unlink-sticky-other-owner", "program", "permission",
             "sticky bit: root may unlink, and the model must say so")
    c.at("unlinkat", "d3/s2", 0)
    out.append(c)

    # -- 13-15: rename / link ------------------------------------------------
    c = Case("c13-rename-into-missing-dir", "program", "namespace",
             "ENOENT when the rename target's parent does not exist")
    c.at2_dir("renameat", "d1/a_rw", "d1/nodir/x")
    out.append(c)

    c = Case("c14-link-then-unlink", "program", "link",
             "hardlink raises nlink; unlink leaves the original")
    c.at2_dir("linkat", "d1/hub", "d1/hub2", 0)
    c.at("unlinkat", "d1/hub2", 0)
    out.append(c)

    c = Case("c15-renameat2-noreplace", "program", "flags",
             "RENAME_NOREPLACE onto an existing name is EEXIST")
    c.at2_dir("renameat2", "d1/a_rw", "d1/a_ro", 1)
    out.append(c)

    # -- 16-18: ownership / mode --------------------------------------------
    c = Case("c16-chown-other-file-as-user", "program", "permission",
             "chown to another uid needs privilege")
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("chown", "d1/a_rw", 1001, 1001, dirfd=False)
    c.call("setresuid", [L(UID_ROOT), L(UID_ROOT), L(UID_ROOT)])
    out.append(c)

    c = Case("c17-fchmodat2-flags", "program", "flags",
             "fchmodat2 with AT_SYMLINK_NOFOLLOW on a regular file")
    c.at("fchmodat2", "d1/a_rw", 0o640, AT_SYMLINK_NOFOLLOW)
    out.append(c)

    c = Case("c18-utimensat-now", "program", "time",
             "UTIME_NOW/UTIME_OMIT sentinels must be honoured, not taken as times")
    t = c.times(0, (1 << 30) - 1, 0, (1 << 30) - 2)
    c.at("utimensat", "d1/a_rw", V(t), 0)
    out.append(c)

    # -- 19-21: read paths / types ------------------------------------------
    c = Case("c19-getdents-on-file-fd", "program", "type",
             "getdents64 on a file descriptor is ENOTDIR")
    fd = c.v("fd", 1)
    b = c.buf()
    c.at("openat", "d1/a_rw", O_RDONLY, 0, ret=fd)
    c.call("getdents64", [V(fd), V(b), L(256)])
    c.call("close", [V(fd)])
    out.append(c)

    c = Case("c20-open-dir-then-write", "program", "type",
             "write on a directory descriptor is EBADF")
    fd = c.v("fd", 2)
    b = c.buf()
    c.at("openat", "d1", O_RDONLY | O_DIRECTORY, 0, ret=fd)
    c.call("write", [V(fd), V(b), L(16)])
    c.call("close", [V(fd)])
    out.append(c)

    c = Case("c21-lseek-dir", "program", "type",
             "lseek on a directory descriptor is ESPIPE")
    fd = c.v("fd", 2)
    c.at("openat", "d1", O_RDONLY | O_DIRECTORY, 0, ret=fd)
    c.call("lseek", [V(fd), L(0), L(1)])
    c.call("close", [V(fd)])
    out.append(c)

    # -- 22-23: symlink / xattr ---------------------------------------------
    c = Case("c22-symlink-then-open-nofollow", "program", "symlink",
             "O_NOFOLLOW on a symlink is ELOOP, not ENOENT")
    c.symlinkat("d1/a_rw", "d1/lnk")
    c.at("openat", "d1/lnk", O_RDONLY | O_NOFOLLOW, 0)
    out.append(c)

    c = Case("c23-xattr-roundtrip", "program", "xattr",
             "set/get/list/remove xattr on an owned file")
    v = c.buf()
    ni = c.prog.new_str("user.foo")
    vi = c.prog.new_str("bar")
    # The xattr calls have no dirfd.  Their first argument is the path itself,
    # so passing AT_FDCWD here hands the guest the pointer -100 and every one
    # of these comes back EFAULT before the kernel looks at anything.
    c.call("setxattr", [V(c.p("d1/xattr_f")), V(ni), V(vi), L(3), L(0)])
    c.call("getxattr", [V(c.p("d1/xattr_f")), V(ni), V(v), L(64)])
    c.call("listxattr", [V(c.p("d1/xattr_f")), V(v), L(256)])
    c.call("removexattr", [V(c.p("d1/xattr_f")), V(ni)])
    out.append(c)

    # -- 24-25: fallocate, the domain with three confirmed bugs -------------
    c = Case("c24-fallocate-punch", "program", "fallocate",
             "PUNCH_HOLE|KEEP_SIZE is the one mode ext2 implements")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_rw", O_RDWR, 0, ret=fd)
    c.call("fallocate", [V(fd), L(FA_PUNCH_HOLE | FA_KEEP_SIZE), L(0), L(4096)])
    c.call("close", [V(fd)])
    out.append(c)

    c = Case("c25-fallocate-badflag", "program", "fallocate",
             "a bit outside the supported mask is EOPNOTSUPP, not EINVAL")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_rw", O_RDWR, 0, ret=fd)
    c.call("fallocate", [V(fd), L(0x04), L(0), L(4096)])
    c.call("close", [V(fd)])
    out.append(c)

    # -- 26-29: permission-gate probes --------------------------------------
    # The model already predicts the Linux answer for all four; a guest that
    # skips the gate answers 0 and the divergence is the finding.  c29 is the
    # control that keeps c28 honest: the same sticky filesystem where denial
    # is expected must also allow the directory owner through.
    c = Case("c26-fchmodat-other-owner", "program", "permission",
             "chmod on someone else's file needs owner or CAP_FOWNER")
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("fchmodat", "d1/a_other", 0o777)             # want EPERM
    out.append(c)

    c = Case("c27-utimensat-other-owner", "program", "permission",
             "utimensat with NULL times on a file you cannot write is EPERM")
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("utimensat", "d1/a_other", L(0), L(0))       # ts=NULL, want EPERM
    out.append(c)

    c = Case("c28-sticky-rootdir-denial", "program", "permission",
             "sticky + root-owned dir: uid1000 may not unlink or rmdir inside")
    c.call("mkdirat", [L(AT_FDCWD), V(c.p("d3/rd")), L(0o1777)], ret=0)
    fd = c.v("fd", 1)
    c.at("openat", "d3/rd/f", O_CREAT | O_RDWR, 0o644, ret=fd)
    c.call("mkdirat", [L(AT_FDCWD), V(c.p("d3/rd/e")), L(0o755)], ret=0)
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("unlinkat", "d3/rd/f", 0)                    # want EPERM
    c.at("unlinkat", "d3/rd/e", AT_REMOVEDIR)         # want EPERM
    out.append(c)

    c = Case("c29-sticky-dir-owner-allowed", "program", "permission",
             "control: /d3's owner (uid1000) may unlink another's file in it")
    c.call("setresuid", [L(UID_USER), L(UID_USER), L(UID_USER)])
    c.at("unlinkat", "d3/s2", 0)                      # want 0
    out.append(c)

    # c30: the other half of the setxattr name-vs-size order.
    #
    # p03 pins the name-vs-path order. This pins the name-vs-size order,
    # which is the one that shows up in a campaign: an unprefixed name on
    # an *existing* path, with a value length past the limit.
    #
    # Linux checks the size before the name, so it answers E2BIG (7). The
    # guest parses the name first and answers EOPNOTSUPP (95) -- the name
    # wins over the size. Measured on Linux 5.15 with the same call:
    # errno 7.
    c = Case("c30-setxattr-name-before-size", "program", "xattr",
             "setxattr judges the name before the size on an existing path")
    bad = c.prog.new_str("noDotName")
    vi = c.prog.new_str("bar")
    c.call("setxattr", [V(c.p("d1/a_rw")), V(bad), V(vi), L(4194304), L(0)])
    out.append(c)

    # c31: the xattr *list* has a size cap in Asterinas and none in Linux.
    #
    # The guest's XATTR_LIST_MAX_LEN is 65536, so a list_len above that
    # answers E2BIG (7) before the list is even built. Linux has no such
    # cap: the same call succeeds and returns the list.
    #
    # Measured on Linux 5.15 with list_len = 2^64-2: the call returns the
    # list. Measured on the guest: errno 7.
    c = Case("c31-listxattr-list-too-long", "program", "xattr",
             "listxattr caps the list size; Linux has no cap")
    name = c.prog.new_str("user.foo")
    val = c.prog.new_str("bar")
    c.call("setxattr", [V(c.p("d1/a_rw")), V(name), V(val), L(3), L(0)])
    c.call("listxattr", [V(c.p("d1/a_rw")), V(c.buf()), L(0xFFFFFFFFFFFFFFFE)])
    out.append(c)

    # c32: a uid above the signed 32-bit range.
    #
    # Linux truncates the uid argument to a u32 and takes 0xfffffffb as an
    # ordinary uid -- 4294967291. Asterinas reads the argument as an i32
    # and answers EINVAL for anything negative that is not the -1
    # sentinel, so it rejects the very id Linux accepts.
    #
    # Measured on Linux 5.15, as root: chown(f, 0xfffffffb, -1) succeeds
    # and leaves the file owned by uid 4294967291.
    # Measured on the guest: errno 22.
    c = Case("c32-chown-uid-above-i32", "program", "permission",
             "chown takes a u32 on Linux and an i32 on Asterinas")
    c.at("chown", "d1/a_rw", 0xFFFFFFFB, 0xFFFFFFFF, dirfd=False)
    out.append(c)

    # c33: fallocate on the console.
    #
    # The console is a character device, and a character device answers
    # ENODEV. The mode word is checked before the object type, so the
    # modes the filesystem does not support answer EOPNOTSUPP (95)
    # first.
    #
    # Measured on the guest: mode 0 -> 19, mode 1 -> 19, mode 2 -> 95,
    # mode 3 -> 19.
    # Measured on Linux 5.15, on a terminal: mode 0 -> 19, mode 2 -> 95.
    #
    # The two kernels agree, so this is not a divergence: the case is
    # here to keep the model's answer pinned.
    c = Case("c33-fallocate-console", "program", "fallocate",
             "fallocate on the console is ENODEV")
    c.call("fallocate", [Arg.lit(2), Arg.lit(0), Arg.lit(0), Arg.lit(4096)])
    out.append(c)

    # P10: the audited upstream #3866, one struct field away from the seed.
    # The ext2 core answers ESTALE for a deleted root inode; the VFS
    # adapter's infallible root_inode() unwrap() turns that into a panic
    # before the first syscall runs.
    c = Case("p11-ext2-root-inode-deleted", "image", "block",
             "CONFIRMED: root inode with links_count=0 panics mount "
             "(fs.rs unwrap, upstream #3866)")
    c.image_note = "seed with inode 2 i_links_count zeroed"
    c.recipe = {"kind": "seed_poke"}
    out.append(c)

    return out


# ---------------------------------------------------------------------------
# 10 probes: the confirmed bugs in minimal form + the image-side controls
# ---------------------------------------------------------------------------

def probe_cases():
    out = []

    # P1: fallocate mode 0 -- the kernel answers EINVAL where Linux says
    # EOPNOTSUPP.  One op, no setup beyond the open.
    c = Case("p01-fallocate-mode0", "program", "fallocate",
             "CONFIRMED: fallocate mode 0 returns EINVAL, Linux returns EOPNOTSUPP")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_rw", O_RDWR, 0, ret=fd)
    c.call("fallocate", [V(fd), L(0), L(0), L(4096)])
    c.call("close", [V(fd)])
    out.append(c)

    # P2: fallocate mode 5 = PUNCH_HOLE|ZERO_RANGE, mutually exclusive.  Linux
    # rejects it with EOPNOTSUPP; the kernel accepted it and changed the file
    # (100 -> 4101 bytes) while reporting success.
    c = Case("p02-fallocate-mode5", "program", "fallocate",
             "CONFIRMED: mutually-exclusive flags reported success and wrote")
    fd = c.v("fd", 1)
    c.at("openat", "d1/a_rw", O_RDWR, 0, ret=fd)
    c.call("fallocate", [V(fd), L(FA_PUNCH_HOLE | 0x10), L(0), L(4096)])
    c.call("close", [V(fd)])
    out.append(c)

    # P3/P4: xattr name-before-path argument order.
    #
    # The order only shows itself when one input is good and the other is
    # bad, so the case needs both directions plus a control.  A missing path
    # with a namespace-less name is the discriminator: Linux answers ENOENT
    # (2) because it resolves the path first, Asterinas answers EOPNOTSUPP
    # (95) because it judges the name first.  A missing path with a legal
    # name is the control that proves the path is really the broken half --
    # without it, "95 everywhere" would look identical.
    c = Case("p03-setxattr-order", "program", "xattr",
             "CONFIRMED: setxattr validates the name before the path")
    good = c.prog.new_str("user.foo")
    bad = c.prog.new_str("noDotName")
    vi = c.prog.new_str("bar")
    here = c.p("d1/a_rw")
    gone = c.p("d1/does_not_exist")
    c.call("setxattr", [V(gone), V(bad), V(vi), L(3), L(0)])   # want ENOENT
    c.call("setxattr", [V(gone), V(good), V(vi), L(3), L(0)])  # want ENOENT
    c.call("setxattr", [V(here), V(bad), V(vi), L(3), L(0)])   # want EOPNOTSUPP
    c.call("setxattr", [V(here), V(good), V(vi), L(3), L(0)])  # want 0
    out.append(c)

    c = Case("p04-removexattr-acl", "program", "xattr",
             "CONFIRMED: removexattr accepts system.posix_acl_*")
    ni = c.prog.new_str("system.posix_acl_access")
    nj = c.prog.new_str("system.posix_acl_default")
    c.call("removexattr", [V(c.p("d1/a_rw")), V(ni)])
    c.call("removexattr", [V(c.p("d1/a_rw")), V(nj)])
    out.append(c)

    # P5: the control for the four image cases.  A GPT header with sane
    # fields must NOT panic.  Without this, "the guest booted" could just mean
    # "parse_gpt was not reached".
    c = Case("p05-gpt-control", "image", "block",
             "CONTROL: well-formed GPT header fields must boot cleanly")
    c.image_note = "GPT header, size_of_partition_entry=128, nr=128, lba=2"
    c.recipe = {"kind": "gpt", "size_of_entry": 128, "nr_entries": 128,
                "entry_lba": 2}
    out.append(c)

    c = Case("p06-gpt-zero-entry-size", "image", "block",
             "CONFIRMED: size_of_partition_entry=0 divides by zero "
             "(partition.rs:223)")
    c.image_note = "size_of_partition_entry=0"
    c.recipe = {"kind": "gpt", "size_of_entry": 0, "nr_entries": 128,
                "entry_lba": 2}
    out.append(c)

    c = Case("p07-gpt-huge-entry-size", "image", "block",
             "CONFIRMED: size_of_partition_entry=1024 divides by zero "
             "(partition.rs:224)")
    c.image_note = "size_of_partition_entry=1024"
    c.recipe = {"kind": "gpt", "size_of_entry": 1024, "nr_entries": 128,
                "entry_lba": 2}
    out.append(c)

    c = Case("p08-gpt-entry-lba-out-of-range", "image", "block",
             "CONFIRMED: partition_entry_lba past the end is an unwrapped "
             "InvalidArgs (partition.rs:228)")
    c.image_note = "partition_entry_lba=0x00FFFFF0"
    c.recipe = {"kind": "gpt", "size_of_entry": 128, "nr_entries": 128,
                "entry_lba": 0x00FFFFF0}
    out.append(c)

    # One-sector device: too small to hold a GPT header at all.  Same code
    # path as partition.rs:214, reached by size rather than by field value.
    c = Case("p09-tiny-device", "image", "block",
             "CONFIRMED: a 512-byte device panics reading the GPT header "
             "(partition.rs:214)")
    c.image_note = "512-byte device"
    c.recipe = {"kind": "zeros", "bytes": 512}
    out.append(c)

    # The pristine ext2 image with no GPT anywhere: the everyday case, and
    # the one a broken harness would also break.
    c = Case("p10-plain-image", "image", "block",
             "CONTROL: a plain image with no partition table boots cleanly")
    c.image_note = "pristine seed image, no GPT"
    c.recipe = {"kind": "seed"}
    out.append(c)

    return out


# GPT header layout, from include/uapi/linux/... as the kernel reads it:
# signature(8) revision(4) header_size(4) crc(4) reserved(4) my_lba(8)
# alternate_lba(8) first_usable_lba(8) last_usable_lba(8)
# disk_guid(16) partition_entry_lba(8) nr_partition_entries(4)
# sizeof_partition_entry(4) partition_entry_array_crc(4)
GPT_ENTRY_LBA_OFF = 72
GPT_NR_ENTRIES_OFF = 80
GPT_ENTRY_SIZE_OFF = 84


def gpt_header(size_of_entry, nr_entries, entry_lba, disk_bytes=8 << 20):
    """An 8 MiB image whose LBA 1 is a GPT header with the given fields.

    LBA 0 stays all zero, which is exactly the condition in `parse()` that
    takes the GPT arm: `mbr.check_signature()` is false, so the code reads a
    GPT header it never asked for.  That is the bug; the control reproduces
    the same shape with values that happen to be safe.
    """
    img = bytearray(disk_bytes)
    h = 512
    img[h:h + 8] = b"EFI PART"
    struct.pack_into("<I", img, h + 8, 0x00010000)      # revision
    struct.pack_into("<I", img, h + 12, 92)            # header size
    struct.pack_into("<Q", img, h + 24, 1)             # my_lba
    struct.pack_into("<Q", img, h + 32, disk_bytes // 512 - 1)   # alternate
    struct.pack_into("<Q", img, h + 40, 34)            # first usable
    struct.pack_into("<Q", img, h + 48, disk_bytes // 512 - 34)  # last usable
    img[h + 56:h + 72] = b"\x11" * 16                  # disk guid
    struct.pack_into("<Q", img, h + GPT_ENTRY_LBA_OFF, entry_lba)
    struct.pack_into("<I", img, h + GPT_NR_ENTRIES_OFF, nr_entries)
    struct.pack_into("<I", img, h + GPT_ENTRY_SIZE_OFF, size_of_entry)
    return bytes(img)


def seed_poke_root_inode_deleted(seed_bytes):
    """The seed image with inode 2's link count zeroed.

    ext2 inode numbers are 1-based and inode 2 is the root. Zeroing
    i_links_count is exactly what a delete does, so the next mount resolves
    the root inode to ESTALE -- upstream #3866's trigger, reached by one
    struct field instead of a hand-built image. The layout walk is the
    on-disk contract (superblock at 1024, group descriptors in the block
    after the first data block, i_links_count at offset 26 of the raw
    inode), so it stays correct for any block size or inode size the seed
    is built with.
    """
    if seed_bytes is None:
        raise ValueError("seed_poke needs a seed image")
    buf = bytearray(seed_bytes)
    sb = 1024
    block_size = 1024 << int.from_bytes(buf[sb + 24:sb + 28], "little")
    inode_size = int.from_bytes(buf[sb + 88:sb + 90], "little") or 128
    first_data_block = int.from_bytes(buf[sb + 20:sb + 24], "little")
    gd = (first_data_block + 1) * block_size       # group 0's descriptor
    inode_table = int.from_bytes(buf[gd + 8:gd + 12], "little") * block_size
    off = inode_table + inode_size * (2 - 1)
    buf[off + 26:off + 28] = b"\x00\x00"           # i_links_count = 0
    return bytes(buf)


def build_image(rec, seed_bytes):
    """Materialise an image case from its recorded recipe.

    The images are not committed: five 8 MiB blobs would dominate the
    repository for no benefit, since each is a dozen bytes of header on top
    of zeros.  The recipe is committed instead and rebuilt on the runner, so
    what is under version control is the *intent* -- "partition_entry_lba is
    0x00FFFFF0" -- rather than a hex dump nobody can review.
    """
    recipe = rec.get("image_recipe") or {}
    kind = recipe.get("kind")
    if kind == "gpt":
        return gpt_header(recipe["size_of_entry"], recipe["nr_entries"],
                          recipe["entry_lba"], recipe.get("bytes", 8 << 20))
    if kind == "zeros":
        return b"\x00" * recipe["bytes"]
    if kind == "seed":
        if seed_bytes is None:
            raise ValueError("case %s needs a seed image" % rec["id"])
        return seed_bytes
    if kind == "seed_poke":
        return seed_poke_root_inode_deleted(seed_bytes)
    raise ValueError("unknown image recipe %r" % kind)


def build_image_delta(rec, images_dir, seed_bytes):
    """Materialise a retained case from its delta (canary/images.json).

    Retained images are (base, delta) pairs written by
    `tools/retain_images.py`; the delta names the seed it was built against
    and `tools/imagedelta.py` refuses a mismatched base, so a runner that
    rebuilt the seed image cannot silently decode a plausible but wrong
    filesystem.
    """
    delta_name = rec.get("image_delta")
    if not delta_name:
        raise ValueError("case %s has neither recipe nor delta" % rec["id"])
    path = os.path.join(images_dir, os.path.basename(delta_name))
    if not os.path.exists(path):
        raise ValueError("delta missing: %s" % path)
    doc = imagedelta.from_json(open(path).read())
    if seed_bytes is None:
        raise ValueError("case %s needs a seed image" % rec["id"])
    return imagedelta.apply(seed_bytes, doc)

# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default=os.path.join(ROOT, "canary"),
                    help="canary directory (default: ./canary)")
    ap.add_argument("--seed", default=None,
                    help="pristine seed image; only needed for --check or "
                         "--write-images")
    ap.add_argument("--write-images", action="store_true",
                    help="also materialise the image cases under <out>/images "
                         "(8 MiB each -- for local debugging, not for git)")
    ap.add_argument("--check", action="store_true",
                    help="regenerate and fail if anything changed; the CI "
                         "form of this script is a drift detector")
    args = ap.parse_args()

    cases = program_cases() + probe_cases()

    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids)), "duplicate case id"

    seed_bytes = None
    if args.seed:
        seed_bytes = open(args.seed, "rb").read()

    manifest = []
    for c in cases:
        rec = {"id": c.id, "kind": c.kind, "domain": c.domain,
               "note": c.note, "ops": 0, "file": None, "sha256": None}
        if c.kind == "program":
            blob = c.blob()
            rec["file"] = "cases/" + c.id + ".prog"
            rec["ops"] = len(c.prog.syscalls)
            rec["sha256"] = hashlib.sha256(blob).hexdigest()[:16]
            rec["summary"] = [repr(s) for s in c.prog.syscalls]
        else:
            rec["image_recipe"] = c.recipe
            rec["summary"] = c.image_note
            if args.write_images:
                data = build_image(rec, seed_bytes)
                with open(os.path.join(args.out, "images", c.id + ".img"),
                          "wb") as f:
                    f.write(data)
                rec["sha256"] = hashlib.sha256(data).hexdigest()[:16]
        manifest.append(rec)

    doc = {"version": 1, "seed_sha256":
           hashlib.sha256(seed_bytes).hexdigest()[:16] if seed_bytes else None,
           "cases": manifest}
    text = json.dumps(doc, indent=2) + "\n"
    mpath = os.path.join(args.out, "manifest.json")

    if args.check:
        drift = []
        if os.path.exists(mpath):
            old = json.load(open(mpath))
            old_by = {r["id"]: r for r in old.get("cases", [])}
            for r in manifest:
                o = old_by.get(r["id"])
                if o is None:
                    drift.append("new case %s" % r["id"])
                    continue
                if o.get("sha256") != r["sha256"] or \
                        o.get("ops") != r["ops"]:
                    drift.append("%s changed (%s -> %s)"
                                 % (r["id"], o.get("sha256"), r["sha256"]))
                    continue
                # The image cases never get a sha256 unless --write-images
                # was passed, so for them the recipe is the only thing that
                # says what the case does -- and it was not compared at
                # all. Changing a probe's recipe (the entry size it puts in
                # the partition table, say) left the case doing something
                # else while the manifest still described the old thing,
                # and `known-divergences.json` still claimed it reproduced
                # its divergence.
                if o.get("image_recipe") != r.get("image_recipe"):
                    drift.append("%s image recipe changed" % r["id"])
                    continue
                # The committed .prog file itself is the case. The manifest
                # records the hash of the blob the generator produced, but
                # the file on disk is what canary.py actually runs, and
                # nothing compared the two: editing a committed .prog (or
                # corrupting it in a commit) passed this check while the
                # baseline described a different program. The check is
                # "is the committed canary reproducible", so it has to read
                # the committed canary.
                if r["kind"] == "program":
                    path = os.path.join(args.out, "cases", r["id"] + ".prog")
                    if not os.path.exists(path):
                        drift.append("%s: committed .prog is missing" % r["id"])
                        continue
                    with open(path, "rb") as f:
                        disk = f.read()
                    if hashlib.sha256(disk).hexdigest()[:16] != r["sha256"]:
                        drift.append("%s: committed .prog does not match the "
                                     "manifest" % r["id"])
            for cid in old_by:
                if cid not in ids:
                    drift.append("case %s was deleted" % cid)
            # The seed the canary was built against is part of the
            # baseline. Without a --seed there is nothing to compare it
            # against, so the check says so instead of passing silently.
            if args.seed:
                old_seed = old.get("seed_sha256")
                new_seed = doc["seed_sha256"]
                if old_seed != new_seed:
                    drift.append("seed image changed (%s -> %s)"
                                 % (old_seed, new_seed))
            elif old.get("seed_sha256") is not None:
                drift.append("the canary was built against a seed image, but "
                             "this check did not get one (--seed)")
        else:
            drift.append("manifest.json does not exist yet")
        if drift:
            for d in drift:
                print("DRIFT: " + d)
            print("\nRun `python3 tools/mkcanary.py` and commit the result if "
                  "the change is intended.")
            return 1
        print("canary: up to date (%d cases)" % len(manifest))
        return 0

    os.makedirs(os.path.join(args.out, "cases"), exist_ok=True)
    if args.write_images:
        os.makedirs(os.path.join(args.out, "images"), exist_ok=True)
    for c in cases:
        if c.kind != "program":
            continue
        with open(os.path.join(args.out, "cases", c.id + ".prog"), "wb") as f:
            f.write(c.blob())
    with open(mpath, "w") as f:
        f.write(text)

    n_prog = sum(1 for r in manifest if r["kind"] == "program")
    print("canary: %d cases (%d program, %d image) in %s"
          % (len(manifest), n_prog, len(manifest) - n_prog, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
