#!/usr/bin/env python3
"""Ask Linux the questions the oracle's model answers, and compare.

The oracle's model predicts an errno for every call. Whether that
prediction is right is not a matter of opinion: Linux answers the same
call, and the model is wrong when the two disagree.

This tool asks Linux through the syscall interface -- so the syscall
numbers and the argument marshalling cannot be wrong the way a libc
wrapper can be -- and puts the model's answer next to it.

    $ python3 tools/probe_model_vs_linux.py
    $ python3 tools/probe_model_vs_linux.py --kernel lkl \
          --lkl-lib /path/to/liblkl.so --lkl-image fixtures/fix0.img

It needs a writable scratch directory and the oracle package importable,
and it reports the model's answer, Linux's answer, and whether they
agree. A row that disagrees is a rule the model has wrong.

The tree is recreated on disk with the modes and owners the fixture
carries, because Linux's answers depend on them: an unprivileged caller
gets EACCES where root gets OK.

The reference kernel is the host's by default. With `--kernel lkl` it is
a Linux kernel compiled into a library instead: the same model rules are
checked against a second kernel, which says whether a disagreement is a
rule the model got wrong or a kernel the model was never calibrated
against. The syscall numbers are the other way round there -- LKL is
numbered the asm-generic way -- so the two backends carry their own
number tables.
"""

import ctypes
import os
import pathlib
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle.model import Arg_lit, SysReplay, _Arg  # noqa: E402
from oracle.model.image import tree_from_image  # noqa: E402
from oracle.program import STRING, Variable  # noqa: E402

try:
    from tools.reference_kernel import (HostKernel, LklKernel, LINUX_NR,  # noqa: E402
                                        LKL_NR, errname)
except ImportError:
    # Run as a script, from the tools directory, rather than imported as
    # `tools.probe_model_vs_linux`.
    from reference_kernel import (HostKernel, LklKernel, LINUX_NR,  # noqa: E402
                                  LKL_NR, errname)

if sys.platform != "linux":
    print("This tool asks the local kernel, so it only runs on Linux.")
    sys.exit(2)

# The fixture's tree: the modes and owners the probes were measured on.
TREE = {
    "d1": ("dir", 0o755, 1000, 0),
    "d1/a_rw": ("file", 0o644, 1000, 0),
    "d1/a_other": ("file", 0o644, 1001, 0),
    "d1/a_priv": ("file", 0o600, 1000, 0),
    "d2": ("dir", 0o755, 1000, 0),
}

ROOT = "/tmp/probe_model_vs_linux"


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


# -- the reference kernel's side --------------------------------------------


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


class Probe:
    """Asks one question of the reference kernel, as a given user.

    The host's kernel answers for the process's identity, so the question
    is asked in a child that has dropped to the caller's uid -- which is
    the whole point, because Linux's answer to a permission question
    depends on who is asking.

    LKL's kernel has its own identity, so the drop is a syscall into the
    library and the question is asked in the same process.
    """

    def __init__(self, kernel):
        self.kernel = kernel
        # The C strings and buffers have to outlive the call they are
        # passed to: ctypes does not copy them.
        self.keep = []

    def cstr(self, s):
        b = ctypes.create_string_buffer(s.encode(), len(s))
        self.keep.append(b)
        return ctypes.addressof(b)

    def buf(self, size=70000):
        b = ctypes.create_string_buffer(size, size)
        self.keep.append(b)
        return ctypes.addressof(b)

    def ask(self, name, uid, gid, args):
        """The errno the kernel gives for this call, as this user.

        `args` are already the kernel's own words: the path is a pointer
        to a C string, the numbers are the integers the call takes.
        """
        if self.kernel.name == "host":
            return self._ask_host(name, uid, gid, args)
        return self._ask_lkl(name, uid, gid, args)

    def _ask_host(self, name, uid, gid, args):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                os.chdir(ROOT)
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
                out = self._call(name, args)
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

    def _ask_lkl(self, name, uid, gid, args):
        # LKL's kernel has its own credentials, so the drop is a syscall
        # into the library. It also cannot go back to root once the saved
        # uid is dropped -- the same rule Linux has -- so each question
        # gets a fresh kernel, in a child process, the way the host's
        # questions each get a fresh process.
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                kernel = self.kernel.spawn()
                kernel.prepare(ROOT)
                kernel.set_credentials(uid, uid, uid, gid, gid, gid)
                out = self._call_on(kernel, name, args)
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

    def _call_on(self, kernel, name, args):
        # The kernel may not have the call under the name the program
        # uses -- the asm-generic table has no plain `chown` -- so the
        # name and the arguments are rearranged first.
        name, args = kernel.translate(name, args)
        nr = kernel.number(name)
        if nr is None:
            return -1
        r = kernel.call(nr, args)
        if r is None:
            return -1
        return -r if r < 0 else 0

    def _call(self, name, args):
        return self._call_on(self.kernel, name, args)


def main():
    global FIXTURE
    argv = sys.argv[1:]
    opts = {"kernel": "host", "lkl_lib": None, "lkl_image": None,
            "fixture": None}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--kernel":
            opts["kernel"] = argv[i + 1]
            i += 2
        elif a == "--lkl-lib":
            opts["lkl_lib"] = argv[i + 1]
            i += 2
        elif a == "--lkl-image":
            opts["lkl_image"] = argv[i + 1]
            i += 2
        elif a == "--fixture":
            opts["fixture"] = argv[i + 1]
            i += 2
        else:
            opts["fixture"] = a
            i += 1

    FIXTURE = (opts["fixture"] or
               os.path.join(os.path.dirname(os.path.dirname(
                   os.path.abspath(__file__))), "fixtures", "fix0.img"))
    if not os.path.exists(FIXTURE):
        print("no fixture at %s" % FIXTURE)
        return 1

    t = model_tree()
    build_tree()

    if opts["kernel"] == "lkl":
        image = opts["lkl_image"] or FIXTURE
        if not opts["lkl_lib"] or not os.path.exists(opts["lkl_lib"]):
            print("the LKL library is not at %r. Build it with "
                  "`make -C tools/lkl` in a checkout of github.com/lkl/linux, "
                  "and pass --lkl-lib <path to liblkl.so>."
                  % opts["lkl_lib"])
            return 1
        kernel = LklKernel(opts["lkl_lib"], image)
        # The kernel is not started here: LKL's kernel cannot be restarted
        # and cannot go back to root once its saved uid is dropped, so
        # each question gets a fresh one, in a child process.
        label = "lkl"
    else:
        kernel = HostKernel()
        label = "host"

    p = Probe(kernel)
    rows = []

    # chown, as the owner of the file.
    for lbl, path, uid, gid, caller in (
        ("chown(own_file, -1, own_gid)", "d1/a_rw", -1, 0, 1000),
        ("chown(own_file, own_uid, -1)", "d1/a_rw", 1000, -1, 1000),
        ("chown(own_file, other_uid, -1)", "d1/a_rw", 12345, -1, 1000),
        ("chown(other_file, -1, own_gid)", "d1/a_other", -1, 0, 1000),
    ):
        m = model_chown(t, path, uid, gid, caller)
        l = p.ask("chown", caller, 0, [
            p.cstr(path), ctypes.c_int(uid).value,
            ctypes.c_int(gid).value])
        rows.append((lbl, m, l))

    # utimensat, as the owner and as a stranger.
    for lbl, path, caller in (
        ("utimensat(own_file, NULL, 0)", "d1/a_rw", 1000),
        ("utimensat(other_file, NULL, 0)", "d1/a_other", 1000),
    ):
        m = model_utimensat(t, path, caller)
        l = p.ask("utimensat", caller, 0, [
            ctypes.c_int(-100).value, p.cstr(path), None, 0])
        rows.append((lbl, m, l))

    # setxattr: the order of the checks.
    for lbl, path, name, size, flags in (
        ("setxattr(good_path, bad_flags, big_size)", "d2", "user.foo", 4194304, -2),
        ("setxattr(good_path, good_flags, big_size)", "d2", "user.foo", 4194304, 0),
        ("setxattr(good_path, good_flags, neg_size)", "d2", "user.foo", -2, 0),
        ("setxattr(good_path, good_flags, bad_name)", "d2", "noDotName", 3, 0),
        ("setxattr(missing_path, bad_name)", "d2/nosuch", "noDotName", 3, 0),
    ):
        m = model_setxattr(t, path, name, size, flags)
        l = p.ask("setxattr", 0, 0, [
            p.cstr(path), p.cstr(name), p.buf(),
            ctypes.c_long(size).value, ctypes.c_int(flags).value])
        rows.append((lbl, m, l))

    shutil.rmtree(ROOT, ignore_errors=True)

    bad = 0
    for lbl, m, l in rows:
        ok = (m == l)
        if not ok:
            bad += 1
        print("%-6s %-42s model=%-13s %s=%s"
              % ("MATCH" if ok else "DIFFER", lbl, errname(m), label,
                 errname(l)))
    print()
    print("%d of %d rules disagree with %s" % (bad, len(rows), label))
    if kernel.name == "lkl":
        kernel.close()
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
