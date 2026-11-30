"""`(uid_t)-1` means "leave this id alone", and the model has to know it.

`setresuid`, `setresgid`, `setreuid` and `setregid` spell "leave this id
alone" as `(uid_t)-1`, which is the u32 all-ones value 0xffffffff. The model
reads arguments as 64-bit words, so the sentinel arrives as 4294967295, and
the comparison against -1 did not recognise it. The model treated
0xffffffff as an ordinary uid and set the effective uid to it.

Measured on Linux (5.15, as root):

    setresuid(4095, 0xffffffff, 2^31) -> ruid=4095 euid=0
    setresuid(4095, 0xfffffffe, 2^31) -> ruid=4095 euid=4294967294
    setreuid(0xffffffff, 0xffffffff)   -> ruid=0     euid=0
    setreuid(0xfffffffe, 0xfffffffe)   -> ruid=4294967294 euid=4294967294

Only the exact all-ones value is the sentinel. 0xfffffffe is an ordinary uid
and stays one -- folding every "large" uid to the sentinel would have made
the model's uid boundary wrong in the other direction, and the boundary is
exactly where the Asterinas bug lives.

This is the model-side counterpart to the guest bug in issue #90: the guest
rejects an effective uid at or above 2^31, while Linux accepts it and drops
the privilege. The model has to predict Linux's behaviour for the
comparison to mean anything.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import syscalls as S  # noqa: E402
from oracle.model import SysReplay, Tree  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402

SAVED_2_31 = 2 ** 31


def _setresuid(r, e, s):
    """The effective uid the model ends up with, and the errno it predicted."""
    t = Tree()
    p = Program(buffers=False)
    p.syscalls = [Syscall(S.NR["setresuid"], "setresuid",
                          [Arg.lit(r), Arg.lit(e), Arg.lit(s)], -1)]
    rp = SysReplay(p, base=t)
    rep = rp.replay()
    return rp.euid, rep.expects[0]


def _setreuid(r, e):
    t = Tree()
    p = Program(buffers=False)
    p.syscalls = [Syscall(S.NR["setreuid"], "setreuid",
                          [Arg.lit(r), Arg.lit(e)], -1)]
    rp = SysReplay(p, base=t)
    rep = rp.replay()
    return rp.euid, rep.expects[0]


def test_the_all_ones_value_is_the_leave_alone_sentinel():
    """0xffffffff leaves the effective uid alone, so it stays 0."""
    euid, errno = _setresuid(4095, 0xFFFFFFFF, SAVED_2_31)
    assert errno == 0
    assert euid == 0, euid


def test_the_value_below_the_sentinel_is_an_ordinary_uid():
    """0xfffffffe is one below the sentinel and is a real uid."""
    euid, errno = _setresuid(4095, 0xFFFFFFFE, SAVED_2_31)
    assert errno == 0
    assert euid == 4294967294, euid


def test_the_uids_around_the_signed_boundary_are_ordinary_uids():
    """The boundary at 2^31 is where the guest bug lives, so the model has to
    be right about it."""
    for value, expected in ((0x7FFFFFFF, 2147483647),
                            (0x80000000, 2147483648),
                            (0xFFFFFFF8, 4294967288)):
        euid, errno = _setresuid(4095, value, SAVED_2_31)
        assert errno == 0
        assert euid == expected, (hex(value), euid)


def test_setreuid_honours_the_sentinel_too():
    euid, errno = _setreuid(0xFFFFFFFF, 0xFFFFFFFF)
    assert errno == 0
    assert euid == 0, euid

    euid, errno = _setreuid(0xFFFFFFFE, 0xFFFFFFFE)
    assert euid == 4294967294, euid


def test_the_sentinel_is_not_eperm_for_an_unprivileged_caller():
    """An unprivileged caller asking for the sentinel is asking for no
    change, which is legal."""
    t = Tree()
    p = Program(buffers=False)
    p.syscalls = [
        Syscall(S.NR["setresuid"], "setresuid",
                [Arg.lit(1000), Arg.lit(1000), Arg.lit(1000)], -1),
        Syscall(S.NR["setresuid"], "setresuid",
                [Arg.lit(1000), Arg.lit(0xFFFFFFFF), Arg.lit(1000)], -1),
    ]
    rp = SysReplay(p, base=t)
    rep = rp.replay()
    assert rep.expects[1] == 0, rep.expects
    assert rp.euid == 1000, rp.euid


def test_the_model_predicts_the_privilege_drop_linux_performs():
    """The whole point of the comparison: the model has to say the file is
    unreadable after the drop, exactly as Linux does."""
    from oracle.model import SysReplay as RS
    for euid, readable in ((0x7FFFFFFF, False),
                            (0x80000000, False),
                            (0xFFFFFFF8, False),
                            (0xFFFFFFFF, True)):
        t = Tree()
        t.nodes["d1"] = t._node("dir", mode=0o755, uid=0, nlink=2)
        t.nodes["d1/secret"] = t._node("file", mode=0o400, uid=0, nlink=1)
        p = Program(buffers=False)
        path = p.new_path_str("d1/secret")
        p.syscalls = [
            Syscall(S.NR["setresuid"], "setresuid",
                    [Arg.lit(4095), Arg.lit(euid), Arg.lit(SAVED_2_31)], -1),
            Syscall(S.NR["openat"], "openat",
                    [Arg.lit((1 << 64) - 100), Arg.var(path),
                     Arg.lit(0), Arg.lit(0)], -1),
        ]
        rep = RS(p, base=t).replay()
        # errno 13 is EACCES.
        assert rep.expects[1] == (0 if readable else 13), \
            (hex(euid), rep.expects)
