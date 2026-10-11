"""Symlink resolution semantics, migrated from oracle/_selftest.py [4]-[8].

The selftest these came from was written against the pre-Program model API
(`M.replay([Op(...)])` with absolute-path tree keys) and could no longer even
import-run against the current model, so its assertions lived nowhere. These
five are the ones tests/ did not already cover (fchmodat2/lchown follow and
no-follow are in test_model_coverage.py):

  * unlink does not follow the final component -- removing a symlink to a
    directory succeeds and removes the link, not the directory;
  * rmdir on a symlink is ENOTDIR, not EISDIR/ENOENT;
  * a symlink loop is ELOOP, not ENOENT (collapsing the two turns every loop
    into a phantom "kernel allowed" finding);
  * a multi-hop chain resolves, and the *final* target is what changes;
  * creating through a dangling symlink materialises the target.
"""
from oracle import syscalls as S
from oracle.model import (SysReplay, Tree, E_OK, E_NOTDIR, E_LOOP)
from oracle.program import Program, Arg, Syscall

AT_FDCWD = (1 << 64) - 100
AT_REMOVEDIR = 0x200
O_WRONLY, O_CREAT = 0o1, 0o100


class P(str):
    """A marker for "mint a STRING variable holding this path"."""
    pass


def _replay(tree, calls):
    """A program of (name, args) pairs replayed over `tree` (not a copy)."""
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
    rep = r.replay()
    return rep, r.t.nodes


def _tree_with_link():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, nlink=3)
    t.nodes["lnk"] = t._node("symlink", uid=0, target="d1")
    return t


def test_unlink_of_a_symlink_to_a_dir_removes_the_link():
    rep, nodes = _replay(_tree_with_link(),
                         [("unlinkat", [AT_FDCWD, P("lnk"), 0])])
    assert rep.expects[0] == E_OK
    assert "lnk" not in nodes
    assert "d1" in nodes


def test_rmdir_on_a_symlink_is_enotdir():
    rep, _ = _replay(_tree_with_link(),
                     [("unlinkat", [AT_FDCWD, P("lnk"), AT_REMOVEDIR])])
    assert rep.expects[0] == E_NOTDIR


def test_symlink_loop_is_eloop_not_enoent():
    t = Tree()
    t.nodes["a"] = t._node("symlink", uid=0, target="b")
    t.nodes["b"] = t._node("symlink", uid=0, target="a")
    # fchmodat rather than chmod: the model has no sc_chmod handler (plain
    # chmod is registered in NR but unmodelled -- the oracle abstains on it),
    # and an abstaining handler would trivially "pass" an E_OK expectation.
    rep, _ = _replay(t, [("fchmodat", [AT_FDCWD, P("a"), 0o644, 0])])
    assert rep.expects[0] == E_LOOP


def test_two_hop_chain_resolves_to_the_final_target():
    t = Tree()
    t.nodes["real"] = t._node("file", mode=0o644, uid=0, size=10)
    t.nodes["s1"] = t._node("symlink", uid=0, target="real")
    t.nodes["s2"] = t._node("symlink", uid=0, target="s1")
    rep, nodes = _replay(t, [("fchmodat", [AT_FDCWD, P("s2"), 0o600, 0])])
    assert rep.expects[0] == E_OK
    assert nodes["real"]["mode"] == 0o600
    assert nodes["s2"]["mode"] != 0o600      # the link itself is untouched


def test_create_through_a_dangling_symlink_materialises_the_target():
    t = Tree()
    t.nodes["lnk"] = t._node("symlink", uid=0, target="missing")
    rep, nodes = _replay(
        t, [("openat", [AT_FDCWD, P("lnk"), O_WRONLY | O_CREAT, 0o644])])
    assert rep.expects[0] == E_OK
    assert nodes["missing"]["type"] == "file"
    assert nodes["lnk"]["type"] == "symlink"
