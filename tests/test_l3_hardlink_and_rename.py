"""Two filesystem facts the model got wrong, both of which cost a finding.

A hard link is another *name* for the same inode, and a rename gives the
destination the *source's* inode. The model got both wrong in a way that
made the guest look wrong:

**Hard links.** The image loader gave every path its own node, so a chmod
through one name of an inode changed only that name in the model while the
guest changed all of them. The L3 metadata check then reported the other
names as drift -- "mode rw-r--r-- -> --------x" on paths the program had
never mentioned -- which is the program being blamed for the guest's
correct behaviour.

**Rename through `renameat`/`rename`.** The shadow tree handled only
`renameat2`. A program that renamed through `renameat` left the shadow
tree unchanged, so the L3 comparison reported the *source* as "missing" and
the destination's new mode as a mismatch. Neither was true: the guest had
done exactly what the program asked.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import syscalls as S  # noqa: E402
from oracle.model import replay  # noqa: E402
from oracle.model.shadow import shadow_tree  # noqa: E402
from oracle.model.tree import Tree  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402

AT_FDCWD = -100


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/a"] = t._node("file", size=100, mode=0o644)
    t.nodes["d1/b"] = t._node("file", size=100, mode=0o644)
    t.nodes["d2"] = t._node("dir", mode=0o755)
    return t


def _hardlinked_tree():
    """Two names for one inode, the way the seed image has them.

    The node is shared by identity, which is what the loader now does for
    every set of paths naming one inode.
    """
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d2"] = t._node("dir", mode=0o755)
    shared = t._node("file", size=100, mode=0o644, nlink=2)
    t.nodes["d1/hub"] = shared
    t.nodes["d2/alias"] = shared
    return t


def _chmod_program(path, mode):
    p = Program(buffers=False)
    pv = p.new_path_str(path)
    p.syscalls.append(Syscall(S.NR["chmod"], "chmod",
                              [Arg.var(pv), Arg.lit(mode)], -1))
    return p


def test_a_hard_linked_path_shares_its_node():
    t = _hardlinked_tree()
    assert t.nodes["d1/hub"] is t.nodes["d2/alias"]


def test_a_chmod_through_one_name_changes_all_of_them():
    """The guest changes every name of the inode; the model has to as well.

    Measured on the guest: `fchmodat2("d2/sub/alias", 0111)` left all six
    names of that inode at `---------x`.
    """
    t = _hardlinked_tree()
    rep = replay(_chmod_program("d2/alias", 0o111), t)
    assert rep.expects == [0]
    assert rep.final_tree["d1/hub"]["mode"] == 0o111
    assert rep.final_tree["d2/alias"]["mode"] == 0o111


def test_a_copy_of_the_tree_keeps_the_paths_sharing_a_node():
    """The copy is what the shadow replay and the L3 comparison work on.

    Copying per path would break the sharing, and the copy is what the
    checks compare against the guest.
    """
    t = _hardlinked_tree()
    c = t.copy()
    assert c.nodes["d1/hub"] is c.nodes["d2/alias"]


def test_a_rename_gives_the_destination_the_source_s_mode():
    """Linux: renaming a 0644 file onto a 0000 file leaves it 0644."""
    t = _tree()
    p = Program(buffers=False)
    old = p.new_path_str("d1/a")
    new = p.new_path_str("d1/b")
    p.syscalls.append(Syscall(S.NR["renameat"], "renameat",
                              [Arg.lit(AT_FDCWD), Arg.var(old),
                               Arg.lit(AT_FDCWD), Arg.var(new)], -1))
    rep = replay(p, t)
    assert rep.expects == [0]
    assert "d1/a" not in rep.final_tree
    # The destination now holds the source's inode, mode included.
    assert rep.final_tree["d1/b"]["mode"] == 0o644


def _trace(prog, errno=0):
    return [{"name": sc.name, "errno": errno, "ret": 0}
            for sc in prog.syscalls]


def test_the_shadow_tree_renames_through_renameat():
    """The shadow tree has to follow the rename.

    It used to handle only `renameat2`, so a rename through `renameat`
    left the shadow tree unchanged and the L3 comparison reported the
    source as missing.
    """
    t = _tree()
    p = Program(buffers=False)
    old = p.new_path_str("d1/a")
    new = p.new_path_str("d1/b")
    p.syscalls.append(Syscall(S.NR["renameat"], "renameat",
                              [Arg.lit(AT_FDCWD), Arg.var(old),
                               Arg.lit(AT_FDCWD), Arg.var(new)], -1))
    shadow = shadow_tree(p, t, _trace(p))
    assert shadow is not None
    assert "d1/a" not in shadow.nodes
    assert "d1/b" in shadow.nodes


def test_the_shadow_tree_renames_through_rename():
    t = _tree()
    p = Program(buffers=False)
    old = p.new_path_str("d1/a")
    new = p.new_path_str("d1/b")
    p.syscalls.append(Syscall(S.NR["rename"], "rename",
                              [Arg.var(old), Arg.var(new)], -1))
    shadow = shadow_tree(p, t, _trace(p))
    assert shadow is not None
    assert "d1/a" not in shadow.nodes
    assert "d1/b" in shadow.nodes


def test_the_shadow_tree_unlinks_through_unlink():
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/a")
    p.syscalls.append(Syscall(S.NR["unlink"], "unlink", [Arg.var(path)], -1))
    shadow = shadow_tree(p, t, _trace(p))
    assert shadow is not None
    assert "d1/a" not in shadow.nodes


# ---- the metadata check has to know a rename touches its destination ----


def test_the_metadata_check_counts_a_rename_destination_as_touched():
    """A rename gives the destination the source's inode, so the
    destination's mode changes.

    The guest's `rename("many/m40", "d1/a_none")` left `d1/a_none` with
    mode 0644 -- the source's -- where it had been 0000. The metadata check
    did not know a rename touches the destination, so it reported the
    destination's new mode as drift nobody in the round had caused.
    """
    from oracle.checks.l3_metadata import _touched

    p = Program(buffers=False)
    old = p.new_path_str("many/m40")
    new = p.new_path_str("d1/a_none")
    p.syscalls.append(Syscall(S.NR["renameat"], "renameat",
                              [Arg.lit(AT_FDCWD), Arg.var(old),
                               Arg.lit(AT_FDCWD), Arg.var(new)], -1))

    class R:
        ops = p.syscalls
        prog = p
        trace = [{"errno": 0, "ret": 0}]

    touched = _touched(R())
    assert "/d1/a_none" in touched, touched


def test_the_metadata_check_counts_a_rename_destination_under_every_rename():
    from oracle.checks.l3_metadata import _touched

    for name, args in (
            ("rename", lambda p: [Arg.var(p.new_path_str("many/m40")),
                                  Arg.var(p.new_path_str("d1/a_none"))]),
            ("renameat", lambda p: [Arg.lit(AT_FDCWD),
                                    Arg.var(p.new_path_str("many/m40")),
                                    Arg.lit(AT_FDCWD),
                                    Arg.var(p.new_path_str("d1/a_none"))]),
            ("renameat2", lambda p: [Arg.lit(AT_FDCWD),
                                      Arg.var(p.new_path_str("many/m40")),
                                      Arg.lit(AT_FDCWD),
                                      Arg.var(p.new_path_str("d1/a_none")),
                                      Arg.lit(0)]),
    ):
        p = Program(buffers=False)
        p.syscalls.append(Syscall(S.NR[name], name, args(p), -1))

        class R:
            ops = p.syscalls
            prog = p
            trace = [{"errno": 0, "ret": 0}]

        assert "/d1/a_none" in _touched(R()), name


# ---- creat truncates, and the privilege check has to see it ---------------


def test_the_privilege_check_sees_a_creat_as_a_write():
    """`creat(path, mode)` is `open(path, O_WRONLY|O_CREAT|O_TRUNC, mode)`.

    It always truncates and it has no flags word to look at. The guest's
    `creat("ro/m51", 0600)` took a 100-byte file down to 0 bytes, and
    because no op in the round looked like a write the check said "no write
    to it succeeded" (dedup priv:4b68ce5bd874).
    """
    from oracle.checks.l3_privilege import _successful_write_paths

    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/a")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["creat"], "creat",
                              [Arg.var(path), Arg.lit(0o600)], fd))
    rep = replay(p, t)

    class R:
        ops = p.syscalls
        prog = p
        trace = [{"errno": 0, "ret": 3}]
        fixture = None

    wrote = _successful_write_paths(R())
    assert wrote, "a creat is a write the check has to see"
    assert any("d1/a" in w for w in wrote), wrote
