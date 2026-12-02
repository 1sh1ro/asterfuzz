"""fchmodat takes three arguments, and the fourth word is not a flag.

The kernel registers it as `sys_fchmodat(args[..3])` and calls
`do_fchmodat(..., ChmodFlags::empty(), ...)`, so the fourth register is
never read as a flag -- it is simply whatever the caller left there.
Linux agrees: raw syscall 268 on x86-64 takes three arguments.

    syscall(268, AT_FDCWD, "fc", 0644, AT_REMOVEDIR) -> 0

`fchmodat2` (452) is the syscall that does take a flag word, and the
kernel registers it with four arguments:

    SYS_FCHMODAT  = 268 => sys_fchmodat(args[..3]);
    SYS_FCHMODAT2 = 452 => sys_fchmodat2(args[..4]);

The model used to read the fourth word of fchmodat as flags and answer
EINVAL for a word that looked like AT_REMOVEDIR. The guest cannot see
that word at all, so every such program was a false divergence -- the
model reported a kernel defect for a register the kernel never looked
at.

The table in oracle/syscalls.py is the generator's view of the same
thing: fchmodat declared four argument kinds, so the mutator drew a
flags word and put it in the program. Both halves are checked here.
"""
from oracle import syscalls as S
from oracle.model import E_OK, E_PERM, E_INVAL
from oracle.model import SysReplay, Tree
from oracle.program import Arg, Program, Syscall

AT_FDCWD = (1 << 64) - 100
AT_SYMLINK_NOFOLLOW = 0x100
AT_REMOVEDIR = 0x200
AT_EMPTY_PATH = 0x1000


class P(str):
    """A marker for "mint a STRING variable holding this path"."""


def _replay(tree, calls, uid=None):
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
    if uid is not None:
        r.uid = uid
    return r.replay(), r.t.nodes


def _tree():
    t = Tree()
    t.nodes["f1"] = t._node("file", mode=0o644, uid=0, gid=0, size=10)
    return t


def _fchmodat(*args):
    return ("fchmodat", list(args))


def test_table_declares_three_arguments():
    """The generator must not draw a flags word for fchmodat."""
    spec = S.SYSCALLS["fchmodat"]
    assert len(spec.args) == 3, [a.kind for a in spec.args]
    assert [a.kind for a in spec.args] == ["DIRFD", "PATH", "MODE"]


def test_fchmodat2_still_declares_a_flags_argument():
    """fchmodat2 (452) is the one that takes flags; it must keep them."""
    spec = S.SYSCALLS["fchmodat2"]
    assert len(spec.args) == 4, [a.kind for a in spec.args]
    assert spec.args[3].kind == "TABLE"


def test_fchmodat_ignores_a_leftover_flags_word():
    """A fourth word that looks like a flag must not change the answer."""
    # The caller is not the file's owner, so the permission check is what
    # the answer turns on -- a leftover word must not turn it into EINVAL.
    for flags in (0, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH, 0xFFFFFFFF):
        rep, _ = _replay(_tree(), [("fchmodat", [AT_FDCWD, P("f1"), 0o644, flags])],
                         uid=1000)
        assert rep.expects[0] == E_PERM, f"leftover=0x{flags:x}"


def test_fchmodat_leftover_word_does_not_mask_a_real_error():
    """The lookup error still wins over the ignored word."""
    rep, _ = _replay(_tree(), [("fchmodat", [AT_FDCWD, P("nope"), 0o644, AT_REMOVEDIR])])
    assert rep.expects[0] != E_OK
    assert rep.expects[0] != E_INVAL


def test_fchmodat_without_a_fourth_word_still_works():
    """The three-argument shape -- what the kernel actually reads."""
    rep, nodes = _replay(_tree(), [("fchmodat", [AT_FDCWD, P("f1"), 0o600])])
    assert rep.expects[0] == E_OK
    assert nodes["f1"]["mode"] == 0o600
