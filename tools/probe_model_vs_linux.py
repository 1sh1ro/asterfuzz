#!/usr/bin/env python3
"""Ask Linux the questions the oracle's model answers, and compare.

The oracle's model predicts an errno for every call. Whether that
prediction is right is not a matter of opinion: Linux answers the same
call, and the model is wrong when the two disagree.

This tool asks Linux through the syscall interface -- so the syscall
numbers and the argument marshalling cannot be wrong the way a libc
wrapper can be -- and puts the model's answer next to it.

    $ python3 tools/probe_model_vs_linux.py

It needs a writable scratch directory and the oracle package importable,
and it reports the model's answer, Linux's answer, and whether they
agree. A row that disagrees is a rule the model has wrong.

The tree is recreated on disk with the modes and owners the fixture
carries, because Linux's answers depend on them: an unprivileged caller
gets EACCES where root gets OK.
"""

import ctypes
import errno
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.model import Arg_lit, SysReplay, _Arg  # noqa: E402
from oracle.model.image import tree_from_image  # noqa: E402
from oracle.program import STRING, Variable  # noqa: E402

if sys.platform != "linux":
    print("This tool asks the local kernel, so it only runs on Linux.")
    sys.exit(2)
libc = ctypes.CDLL("libc.so.6", use_errno=True)

# x86-64 syscall numbers.
NR = {
    "chown": 92, "utimensat": 280, "setxattr": 188,
}

NAMES = {0: "OK", 1: "EPERM", 2: "ENOENT", 6: "ENXIO", 7: "E2BIG",
         9: "EBADF", 13: "EACCES", 14: "EFAULT", 17: "EEXIST", 19: "ENODEV",
         20: "ENOTDIR", 22: "EINVAL", 29: "ESPIPE", 34: "ERANGE",
         61: "ENODATA", 95: "EOPNOTSUPP"}

# The fixture's tree: the modes and owners the probes were measured on.
TREE = {
    "d1": ("dir", 0o755, 1000, 0),
    "d1/a_rw": ("file", 0o644, 1000, 0),
    "d1/a_other": ("file", 0o644, 1001, 0),
    "d1/a_priv": ("file", 0o600, 1000, 0),
    "d2": ("dir", 0o755, 1000, 0),
}

ROOT = "/tmp/probe_model_vs_linux"


def n(e):
    return "%s(%d)" % (NAMES.get(e, "?"), e)


def syscall(name, *args):
    ctypes.set_errno(0)
    r = libc.syscall(NR[name], *args)
    if r < 0 and r > -4096:
        return ctypes.get_errno()
    return 0


def cstr(s):
    return ctypes.c_char_p(s.encode())


def buf(size=70000):
    return ctypes.cast(ctypes.create_string_buffer(size, size),
                        ctypes.c_void_p)


# -- the model's side --------------------------------------------------------


class _Sc:
    def __init__(self, args):
        self.args = args


class _Prog:
    def __init__(self, variables=None):
        self.variables = variables or []


def model_tree():
    """The model's tree, with the same modes and owners as TREE."""
    t = tree_from_image(open(FIXTURE, "rb").read())
    return t


def _v(s):
    return Variable("p", STRING, len(s) + 1, s.encode() + b"\0")


def model_chown(t, path, uid, gid, caller):
    v = _v(path)
    r = SysReplay(_Prog([v]), t)
    r.ids = (caller, caller, 0)
    r.uid = caller
    return r.sc_chown(_Sc([_Arg(index=0, is_variable=1), Arg_lit(uid),
                           Arg_lit(gid)]))


def model_utimensat(t, path, caller):
    v = _v(path)
    r = SysReplay(_Prog([v]), t)
    r.ids = (caller, caller, 0)
    r.uid = caller
    return r.sc_utimensat(_Sc([Arg_lit(-100), _Arg(index=0, is_variable=1),
                                Arg_lit(0), Arg_lit(0)]))


def model_setxattr(t, path, name, size, flags, caller=0):
    v = _v(path)
    vn = _v(name)
    vv = Variable("v", 1, 16, b"v")
    r = SysReplay(_Prog([v, vn, vv]), t)
    r.ids = (caller, caller, 0)
    r.uid = caller
    return r.sc_setxattr(_Sc([_Arg(index=0, is_variable=1),
                               _Arg(index=1, is_variable=1),
                               _Arg(index=2, is_variable=1),
                               Arg_lit(size), Arg_lit(flags)]))


# -- Linux's side ------------------------------------------------------------


def build_tree():
    shutil.rmtree(ROOT, ignore_errors=True)
    for name, (kind, mode, uid, gid) in TREE.items():
        p = os.path.join(ROOT, name)
        if kind == "dir":
            os.makedirs(p, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(b"x" * 100)
            os.chown(p, uid, gid)
            os.chmod(p, mode)


def as_user(uid, gid, body):
    """Run `body` with the given identity and return its errno.

    The child drops its privileges -- which is the whole point, because
    Linux's answer to a permission question depends on who is asking --
    and hands the result back through a pipe.
    """
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.chdir(ROOT)
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            out = body()
            os.write(w, ("%d\n" % out).encode())
        except BaseException:
            os.write(w, b"-1\n")
        finally:
            os.close(w)
            os._exit(0)
    os.close(w)
    data = os.read(r, 64)
    os.close(r)
    os.waitpid(pid, 0)
    try:
        return int(data.strip())
    except ValueError:
        return -1


def main():
    global FIXTURE
    FIXTURE = (sys.argv[1] if len(sys.argv) > 1
               else os.path.join(os.path.dirname(os.path.dirname(
                   os.path.abspath(__file__))), "fixtures", "fix0.img"))
    if not os.path.exists(FIXTURE):
        print("no fixture at %s" % FIXTURE)
        return 1

    t = model_tree()
    build_tree()
    rows = []

    # chown, as the owner of the file.
    for label, path, uid, gid, caller in (
        ("chown(own_file, -1, own_gid)", "d1/a_rw", -1, 0, 1000),
        ("chown(own_file, own_uid, -1)", "d1/a_rw", 1000, -1, 1000),
        ("chown(own_file, other_uid, -1)", "d1/a_rw", 12345, -1, 1000),
        ("chown(other_file, -1, own_gid)", "d1/a_other", -1, 0, 1000),
    ):
        m = model_chown(t, path, uid, gid, caller)
        l = as_user(caller, 0, lambda: syscall(
            "chown", cstr(path), ctypes.c_int(uid).value,
            ctypes.c_int(gid).value))
        rows.append((label, m, l))

    # utimensat, as the owner and as a stranger.
    for label, path, caller in (
        ("utimensat(own_file, NULL, 0)", "d1/a_rw", 1000),
        ("utimensat(other_file, NULL, 0)", "d1/a_other", 1000),
    ):
        m = model_utimensat(t, path, caller)
        l = as_user(caller, 0, lambda: syscall(
            "utimensat", ctypes.c_int(-100).value, cstr(path), None, 0))
        rows.append((label, m, l))

    # setxattr: the order of the checks.
    for label, path, name, size, flags in (
        ("setxattr(good_path, bad_flags, big_size)", "d2", "user.foo", 4194304, -2),
        ("setxattr(good_path, good_flags, big_size)", "d2", "user.foo", 4194304, 0),
        ("setxattr(good_path, good_flags, neg_size)", "d2", "user.foo", -2, 0),
        ("setxattr(good_path, good_flags, bad_name)", "d2", "noDotName", 3, 0),
        ("setxattr(missing_path, bad_name)", "d2/nosuch", "noDotName", 3, 0),
    ):
        m = model_setxattr(t, path, name, size, flags)
        l = as_user(0, 0, lambda: syscall(
            "setxattr", cstr(path), cstr(name), buf(),
            ctypes.c_long(size).value, ctypes.c_int(flags).value))
        rows.append((label, m, l))

    shutil.rmtree(ROOT, ignore_errors=True)

    bad = 0
    for label, m, l in rows:
        ok = (m == l)
        if not ok:
            bad += 1
        print("%-6s %-42s model=%-13s linux=%s"
              % ("MATCH" if ok else "DIFFER", label, n(m), n(l)))
    print()
    print("%d of %d rules disagree with Linux" % (bad, len(rows)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
