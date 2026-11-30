"""A metadata change the program made through a descriptor is not drift.

`l3.metadata` compares the guest's pre-program and post-remount listings and
reports a change on a path the program never explicitly targeted. It only
understood pathname-targeted calls, so a program that opened a file and then
chmodded it looked like it had never touched that path -- and the oracle
reported the program's own change back as an unexplained one.

The descriptor names the file just as well as a path does: it is the same
inode. The fd table the repository already keeps carries the mapping, and the
numbers in it come from the trace's own return values, which are kernel facts
rather than the model's guess.

This was seen in a real 30-round coverage run on Asterinas 4b0e2d00, where 9
of the 14 unique findings were `l3.metadata`.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import syscalls as S  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402
from oracle.checks.l3_metadata import metadata_drift  # noqa: E402


class _Round:
    """The metadata oracle reads two listings and the program's ops."""

    def __init__(self, ops, prog, trace=None):
        self.pre_ls = {"/d1/xattr_f": {"mode": "rw-r--r--", "uid": "1000",
                                      "gid": "1001"}}
        self.real_ls = {"/d1/xattr_f": {"mode": "rw-rwsrwT", "uid": "1000",
                                       "gid": "1001"}}
        self.prog = prog
        self.ops = ops
        self.trace = trace or []


def _round_with_fd_chmod():
    """The program's shape from the run that opened the issue:

        op13 openat(AT_FDCWD, "d1/xattr_f", ...) -> fd
        op33 fchmod(fd, 4024)
        op35 fchmod(fd, 1982)
    """
    p = Program(buffers=False)
    path = p.new_path_str("d1/xattr_f")
    fd = p.new_var()
    openat = Syscall(S.NR["openat"], "openat",
                     [Arg.lit(S.AT_FDCWD), Arg.var(path),
                      Arg.lit(0o10000000 | 0o100 | 0o1), Arg.lit(0o644)], fd)
    chmod = Syscall(S.NR["fchmod"], "fchmod",
                    [Arg.var(fd), Arg.lit(0o744)], -1)
    ops = [openat, chmod]
    # The trace: the open succeeded and returned descriptor 3.
    trace = [{"errno": 0, "ret": 3}, {"errno": 0, "ret": 0}]
    return _Round(ops, p, trace)


def test_a_chmod_through_a_descriptor_is_not_reported_as_drift():
    assert metadata_drift(_round_with_fd_chmod()) == []


def test_the_drift_on_a_path_nobody_touched_is_still_reported():
    """The exemption must be exactly as narrow as the bug was."""

    class R:
        pre_ls = {"/a": {"mode": "rw-r--r--", "uid": "1000", "gid": "1000"}}
        real_ls = {"/a": {"mode": "rw-------", "uid": "1000", "gid": "1000"}}
        prog = Program(buffers=False)
        ops = []
        trace = []

    assert any("metadata /a: mode" in x for x in metadata_drift(R()))


def test_a_failed_chmod_through_a_descriptor_does_not_exempt_the_path():
    """Only a call that actually succeeded changed anything."""
    r = _round_with_fd_chmod()
    r.trace[1] = {"errno": 1, "ret": -1}      # EPERM
    assert any("metadata /d1/xattr_f: mode" in x for x in metadata_drift(r))


def test_an_unresolvable_descriptor_does_not_exempt_a_path():
    """A descriptor the fd table cannot resolve names no path, and must not
    exempt the path the table happens to hold most recently."""
    p = Program(buffers=False)
    path = p.new_path_str("d1/xattr_f")
    fd = p.new_var()
    ops = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(S.AT_FDCWD), Arg.var(path),
                 Arg.lit(0o10000000 | 0o100 | 0o1), Arg.lit(0o644)], fd),
        # A descriptor nobody opened: 99 is not in the table.
        Syscall(S.NR["fchmod"], "fchmod",
                [Arg.lit(99), Arg.lit(0o744)], -1),
    ]
    trace = [{"errno": 0, "ret": 3}, {"errno": 0, "ret": 0}]
    r = _Round(ops, p, trace)
    assert any("metadata /d1/xattr_f: mode" in x for x in metadata_drift(r))


def test_a_chown_through_a_descriptor_is_not_reported_as_drift():
    p = Program(buffers=False)
    path = p.new_path_str("d1/xattr_f")
    fd = p.new_var()
    ops = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(S.AT_FDCWD), Arg.var(path),
                 Arg.lit(0o10000000 | 0o100 | 0o1), Arg.lit(0o644)], fd),
        Syscall(S.NR["fchown"], "fchown",
                [Arg.var(fd), Arg.lit(1000), Arg.lit(1001)], -1),
    ]
    trace = [{"errno": 0, "ret": 3}, {"errno": 0, "ret": 0}]
    r = _Round(ops, p, trace)
    r.pre_ls = {"/d1/xattr_f": {"mode": "rw-r--r--", "uid": "1000",
                                "gid": "1000"}}
    r.real_ls = {"/d1/xattr_f": {"mode": "rw-r--r--", "uid": "1000",
                                 "gid": "1001"}}
    assert metadata_drift(r) == []


def test_a_setxattr_through_a_descriptor_is_not_reported_as_drift():
    p = Program(buffers=False)
    path = p.new_path_str("d1/xattr_f")
    fd = p.new_var()
    name = p.new_path_str("user.comment")
    ops = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(S.AT_FDCWD), Arg.var(path),
                 Arg.lit(0o10000000 | 0o100 | 0o1), Arg.lit(0o644)], fd),
        Syscall(S.NR["fsetxattr"], "fsetxattr",
                [Arg.var(fd), Arg.var(name), Arg.lit(0), Arg.lit(0)], -1),
    ]
    trace = [{"errno": 0, "ret": 3}, {"errno": 0, "ret": 0}]
    r = _Round(ops, p, trace)
    r.pre_ls = {"/d1/xattr_f": {"mode": "rw-r--r--", "uid": "1000",
                                "gid": "1000"}}
    r.real_ls = {"/d1/xattr_f": {"mode": "rw-r--r--", "uid": "1001",
                                 "gid": "1000"}}
    assert metadata_drift(r) == []


def test_a_descriptor_closed_before_the_chmod_does_not_exempt_the_path():
    """The descriptor has to be live when the metadata call runs."""
    p = Program(buffers=False)
    path = p.new_path_str("d1/xattr_f")
    fd = p.new_var()
    ops = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(S.AT_FDCWD), Arg.var(path),
                 Arg.lit(0o10000000 | 0o100 | 0o1), Arg.lit(0o644)], fd),
        Syscall(S.NR["close"], "close", [Arg.lit(3)], -1),
        Syscall(S.NR["fchmod"], "fchmod",
                [Arg.lit(3), Arg.lit(0o744)], -1),
    ]
    trace = [{"errno": 0, "ret": 3}, {"errno": 0, "ret": 0}, {"errno": 0, "ret": 0}]
    r = _Round(ops, p, trace)
    assert any("metadata /d1/xattr_f: mode" in x for x in metadata_drift(r))
