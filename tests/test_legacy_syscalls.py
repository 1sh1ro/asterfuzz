"""The pre-*at spellings must be modelled, not silently skipped.

`test_model_coverage` proves a handler exists for every syscall in the table;
it cannot see whether the handler *works*. The first version of these handlers
called `_shift_args()`, which used `Syscall` without importing it: every call
raised NameError, `SysReplay.replay()` recorded it as "model error" and marked
the op unmodelled, and the oracle abstained -- the exact failure mode where a
broken handler is indistinguishable from a correct abstention.

So this file pins two things:

  * each bare call behaves like its *at counterpart (same errno, same effect
    on the tree), and
  * replaying them produces no "model error" note at all.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import syscalls as S
from oracle.model import (SysReplay, Tree, E_OK, E_NOENT, E_EXIST,
                          E_NOTEMPTY, E_INVAL)
from oracle.program import Program, Arg, Syscall


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, nlink=3)
    t.nodes["d1/empty"] = t._node("dir", mode=0o755, nlink=2)
    t.nodes["d1/a"] = t._node("file", mode=0o644, size=3)
    t.nodes["f1"] = t._node("file", mode=0o644, size=3)
    t.nodes["lnk"] = t._node("symlink", target="f1")
    return t


def _run(name, args, tree=None):
    """One syscall in its own program, replayed against its own tree copy."""
    p = Program()
    real = []
    for a in args:
        if isinstance(a, str):
            real.append(Arg.var(p.new_str(a)))
        elif a is None:                      # a scratch buffer argument
            real.append(Arg.var(p.new_buf()))
        else:
            real.append(Arg.lit(a))
    p.syscalls = [Syscall(S.NR[name], name, real, ret_index=-1)]
    r = SysReplay(p)
    r.t = tree if tree is not None else _tree()
    rep = r.replay()
    return rep, r


def test_open_creat_mkdir_rmdir_act_on_the_root():
    rep, _ = _run("open", ["f1", 0, 0])
    assert rep.expects == [E_OK]
    assert _run("open", ["nope", 0, 0])[0].expects == [E_NOENT]

    rep, r = _run("creat", ["new", 0o644])
    assert rep.expects == [E_OK]
    assert r.t.nodes["new"]["type"] == "file"

    rep, r = _run("mkdir", ["d9", 0o755])
    assert rep.expects == [E_OK]
    assert r.t.nodes["d9"]["type"] == "dir"
    assert _run("mkdir", ["d1", 0o755])[0].expects == [E_EXIST]

    assert _run("rmdir", ["d1/empty"])[0].expects == [E_OK]
    assert _run("rmdir", ["d1"])[0].expects == [E_NOTEMPTY]


def test_rename_link_symlink_readlink_keep_their_slot_order():
    rep, r = _run("rename", ["f1", "f9"])
    assert rep.expects == [E_OK]
    assert "f9" in r.t.nodes and "f1" not in r.t.nodes

    rep, r = _run("link", ["f1", "f2"])
    assert rep.expects == [E_OK]
    assert r.t.nodes["f1"]["nlink"] == 2

    rep, r = _run("symlink", ["f1", "newlink"])
    assert rep.expects == [E_OK]
    assert r.t.nodes["newlink"]["target"] == "f1"

    # readlinkat(path, buf, size) -- the bare form drops only the dirfd.
    rep, _ = _run("readlink", ["lnk", None, 32])
    assert rep.expects == [E_OK]


def test_mknod_maps_onto_mknodat():
    rep, r = _run("mknod", ["fifo", 0o010644, 0])
    assert rep.expects == [E_OK]
    assert r.t.nodes["fifo"]["type"] == "fifo"


def test_dup_family_returns_and_records_descriptors():
    # 0/1/2 are the guest's console descriptors in the replayer's table.
    rep, r = _run("dup", [0])
    assert rep.expects == [E_OK]
    assert r.by_num[3].kind == "char"          # lowest free number

    rep, r = _run("dup2", [0, 7])
    assert rep.expects == [E_OK]
    assert 7 in r.by_num

    assert _run("dup3", [0, 0, 0])[0].expects == [E_INVAL]   # same number
    assert _run("dup3", [0, 8, 0o4000000])[0].expects == [E_INVAL]
    # A different target is fine even if occupied; dup2/dup3 close it first.
    assert _run("dup3", [0, 1, 0o2000000])[0].expects == [E_OK]


def test_no_legacy_call_falls_back_to_a_model_error():
    """The NameError regression: an op that raises is marked unmodelled and
    the oracle stops speaking, with nothing in the verdict to say so."""
    cases = [
        ("open", ["f1", 0, 0]), ("creat", ["new", 0o644]),
        ("mkdir", ["d9", 0o755]), ("rmdir", ["d1/empty"]),
        ("unlink", ["f1"]), ("rename", ["f1", "f9"]),
        ("link", ["f1", "f2"]), ("symlink", ["f1", "newlink"]),
        ("readlink", ["lnk", None, 32]),
        ("mknod", ["fifo", 0o010644, 0]), ("dup", [0]),
        ("dup2", [0, 7]), ("dup3", [0, 8, 0]),
    ]
    for name, args in cases:
        rep, _ = _run(name, args)
        assert not [n for n in rep.notes if "model error" in n], \
            (name, rep.notes)
        assert rep.enabled == [True], (name, rep.notes)
