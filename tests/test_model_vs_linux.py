"""The model's rules against Linux's measured answers.

Every Linux answer in this file was measured on a Linux 5.15 kernel, with
the fixture's own tree recreated on disk with its modes and owners, and the
same call issued through the syscall interface. The model's answers come
from driving the oracle's own `SysReplay` over the same tree.

The point of the file is that the model's answers are not taken on trust.
When a rule changes, the new answer has to agree with what Linux does --
not with what the model used to say.

    server$ python3 tools/probe_model_vs_linux.py    # re-measure
"""
from oracle.model import E_OK, SysReplay, Tree
from oracle.program import Arg, Program, Syscall

NR = {
    "chown": 92, "utimensat": 280, "setxattr": 188,
}

E_PERM = 1
E_ACCES = 13
E2BIG = 7
E_INVAL = 22
E_OPNOTSUPP = 95


def _tree():
    """The tree the probes were measured on.

    The modes and owners are the fixture's: `a_rw` is owned by uid 1000 with
    mode 0644, `a_other` is owned by uid 1001, `a_priv` is 0600.
    """
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    t.nodes["d1/a_other"] = t._node("file", mode=0o644, uid=1001, size=100)
    t.nodes["d1/a_priv"] = t._node("file", mode=0o600, uid=1000, size=100)
    t.nodes["d2"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    return t


def _replay(uid, program):
    """Run `program`'s calls as uid `uid` and return the predicted errnos."""
    rep = SysReplay(program, base=_tree())
    # `ids` is (uid, euid, gid) and `euid` is a read-only view of it, so
    # the caller's identity is set through the tuple.
    rep.ids = (uid, uid, 0)
    rep.uid = uid
    return rep.replay().expects

def _chown(path, uid_arg, gid_arg):
    p = Program()
    v = p.new_str(path)
    p.syscalls = [Syscall(NR["chown"], "chown",
                          [Arg(index=v, is_variable=1),
                           Arg(value=uid_arg), Arg(value=gid_arg)])]
    return p


def _utimensat(path):
    p = Program()
    v = p.new_str(path)
    p.syscalls = [Syscall(NR["utimensat"], "utimensat",
                          [Arg(value=-100), Arg(index=v, is_variable=1),
                           Arg(value=0), Arg(value=0)])]
    return p


def _setxattr(path, name, size, flags):
    p = Program()
    pv = p.new_str(path)
    nv = p.new_str(name)
    vv = p.new_var(name="v", vtype=1, kind=1)
    p.syscalls = [Syscall(NR["setxattr"], "setxattr",
                          [Arg(index=pv, is_variable=1),
                           Arg(index=nv, is_variable=1),
                           Arg(index=vv, is_variable=1),
                           Arg(value=size), Arg(value=flags)])]
    return p


# --------------------------------------------------------------------------
# chown(2): the owner may chown their own file.
#
# Linux, measured as uid 1000 on a file owned by uid 1000:
#     chown(own_file, -1, own_gid)     -> OK
#     chown(own_file, own_uid, -1)     -> OK
#     chown(own_file, other_uid, -1)   -> EPERM
#     chown(other_file, -1, own_gid)   -> EPERM
#
# The model used to answer EPERM for every non-root call, so the two calls
# Linux allows were reported as model artifacts. The campaign's
# `chown:1:0` finding was one of them.
# --------------------------------------------------------------------------

def test_the_owner_may_chown_their_own_file():
    assert _replay(1000, _chown("d1/a_rw", -1, 0)) == [E_OK]


def test_the_owner_may_set_the_uid_to_their_own():
    assert _replay(1000, _chown("d1/a_rw", 1000, -1)) == [E_OK]


def test_the_owner_may_not_hand_the_file_to_somebody_else():
    assert _replay(1000, _chown("d1/a_rw", 12345, -1)) == [E_PERM]


def test_a_stranger_may_not_chown_at_all():
    assert _replay(1000, _chown("d1/a_other", -1, 0)) == [E_PERM]


def test_root_may_chown_anyway():
    assert _replay(0, _chown("d1/a_other", 12345, 0)) == [E_OK]


# --------------------------------------------------------------------------
# utimensat(2): not the owner is EACCES, not EPERM.
#
# Linux, measured as uid 1000:
#     utimensat(own_file, NULL, 0)   -> OK
#     utimensat(other_file, NULL, 0)  -> EACCES
# --------------------------------------------------------------------------

def test_utimensat_on_a_file_the_caller_owns():
    assert _replay(1000, _utimensat("d1/a_rw")) == [E_OK]


def test_utimensat_on_a_file_the_caller_does_not_own_is_eacces():
    assert _replay(1000, _utimensat("d1/a_other")) == [E_ACCES]


# --------------------------------------------------------------------------
# setxattr(2): the order is path, then flags, then size, then the name.
#
# Linux, measured, one variable changed at a time:
#     missing path, bad flags, bad size, bad name -> ENOENT
#     good path,   bad flags, bad size, bad name -> EINVAL
#     good path,   good flags, bad size, bad name -> E2BIG
#     good path,   good flags, good size, bad name -> EOPNOTSUPP
# --------------------------------------------------------------------------

def test_setxattr_checks_the_flags_before_the_size():
    assert _replay(0, _setxattr("d2", "user.foo", 4194304, -2)) \
        == [E_INVAL]


def test_setxattr_rejects_a_size_past_the_limit():
    assert _replay(0, _setxattr("d2", "user.foo", 4194304, 0)) \
        == [E2BIG]


def test_setxattr_answers_e2big_for_a_negative_size():
    """The size is an unsigned length: -2 is a huge length, not ERANGE."""
    assert _replay(0, _setxattr("d2", "user.foo", -2, 0)) \
        == [E2BIG]


def test_setxattr_rejects_a_name_with_no_namespace():
    assert _replay(0, _setxattr("d2", "noDotName", 3, 0)) \
        == [E_OPNOTSUPP]


def test_setxattr_on_a_missing_path_is_enoent():
    """The path is looked up before the name, so the name does not matter."""
    assert _replay(0, _setxattr("d2/nosuch", "noDotName", 3, 0)) \
        == [2]
