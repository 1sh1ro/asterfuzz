"""fchownat's flag word, from the measured Linux matrix.

The handler ignored the flag word entirely, so any shape havoc produced was
predicted successful.  On one collected run the 0x1400 shape
(AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH) accounted for 121 of 137 divergences --
the model said "success" and the kernel said EINVAL, so every one of them
was reported as a kernel bug.

Measured against Linux 5.15 on an ext2 tree, as root:

    flags=0x0000 -> 0        flags=0x0100 -> 0
    flags=0x1000 -> 0        flags=0x1100 -> 0
    flags=0x0400 -> EINVAL   flags=0x1400 -> EINVAL   flags=0x1500 -> EINVAL

0x400 is AT_SYMLINK_FOLLOW, a linkat word; 0x800 is AT_NO_AUTOMOUNT.  Both
are EINVAL for fchownat.  AT_EMPTY_PATH is accepted even with a real
pathname, unlike the fchownat(2) text, which suggests an fd is required.
"""
from oracle import syscalls as S
from oracle.model import (SysReplay, Tree, E_OK, E_INVAL)
from oracle.program import Program, Arg, Syscall

AT_FDCWD = (1 << 64) - 100
AT_SYMLINK_NOFOLLOW = 0x100
AT_SYMLINK_FOLLOW = 0x400
AT_NO_AUTOMOUNT = 0x800
AT_EMPTY_PATH = 0x1000


class P(str):
    """A marker for "mint a STRING variable holding this path"."""
    pass


def _replay(tree, calls):
    p = Program()
    scs = []
    for name, args in calls:
        real = []
        for a in args:
            real.append(Arg.var(p.new_str(str(a))) if isinstance(a, P)
                        else Arg.lit(a))
        scs.append(Syscall(S.NR[name], name, real))
    p.syscalls = scs
    r = SysReplay(p)
    r.t = tree
    return r.replay(), r.t.nodes


def _tree():
    t = Tree()
    t.nodes["f1"] = t._node("file", mode=0o644, uid=0, gid=0, size=10)
    return t


def _fchownat(flags):
    return ("fchownat", [AT_FDCWD, P("f1"), 0, 1000, flags])


def test_accepted_flag_words():
    for flags in (0, AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH,
                  AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
        rep, _ = _replay(_tree(), [_fchownat(flags)])
        assert rep.expects[0] == E_OK, f"flags=0x{flags:x}"


def test_rejected_flag_words():
    for flags in (AT_SYMLINK_FOLLOW, AT_NO_AUTOMOUNT,
                  AT_SYMLINK_FOLLOW | AT_SYMLINK_NOFOLLOW,
                  AT_SYMLINK_FOLLOW | AT_EMPTY_PATH,
                  AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT,
                  AT_NO_AUTOMOUNT | AT_EMPTY_PATH):
        rep, _ = _replay(_tree(), [_fchownat(flags)])
        assert rep.expects[0] == E_INVAL, f"flags=0x{flags:x}"


def test_a_rejected_flag_word_is_einval_even_for_a_missing_path():
    """The kernel checks the flag word before it looks the path up."""
    rep, _ = _replay(_tree(),
                     [("fchownat", [AT_FDCWD, P("nope"), 0, 1000,
                                    AT_SYMLINK_FOLLOW])])
    assert rep.expects[0] == E_INVAL
