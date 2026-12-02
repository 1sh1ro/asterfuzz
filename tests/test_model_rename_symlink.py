"""A rename moves the name, not the file the name points at.

Measured on Linux 5.15, with "link -> target" in the directory:

    renameat2(AT_FDCWD, "link", AT_FDCWD, "renamed", 0)

leaves "renamed -> target" in place and "target" untouched. Neither the
source nor the destination's final symlink is followed.

The model followed the source's link, so it renamed the *target* and
left the link behind -- and then the listing disagreed with the model
about the type of the destination. That was the campaign's
`integrity:e326cf2b82f0` finding.

The destination is not followed either: a rename replaces the name, so a
destination that is a symlink has the link replaced, not the file it
points at.
"""

from oracle.model.syscalls import replay
from oracle.model.tree import Tree
from oracle.program import Arg, Program, Syscall

S_RENAMEAT2 = 316
AT_FDCWD = -100


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/target"] = t._node("file", size=100, mode=0o644)
    t.nodes["d1/link"] = t._node("symlink", target="d1/target")
    t.nodes["d2"] = t._node("dir", mode=0o755)
    t.nodes["d2/old"] = t._node("file", size=50, mode=0o644)
    return t


def _rename(tree, old, new):
    p = Program(buffers=False)
    i_old = p.new_path_str(old)
    i_new = p.new_path_str(new)
    p.syscalls.append(Syscall(S_RENAMEAT2, "renameat2",
                              [Arg.lit(AT_FDCWD), Arg.var(i_old),
                               Arg.lit(AT_FDCWD), Arg.var(i_new),
                               Arg.lit(0)], -1))
    r = replay(p, tree)
    return r.expects[0], r.final_tree


def test_renaming_a_symlink_moves_the_link_not_its_target():
    errno, tree = _rename(_tree(), "d1/link", "d2/renamed")
    assert errno == 0
    assert "d1/link" not in tree, "the link moved"
    assert tree["d2/renamed"]["type"] == "symlink", tree["d2/renamed"]
    assert tree["d1/target"]["type"] == "file", "the target stayed put"
    assert tree["d1/target"]["size"] == 100


def test_renaming_onto_a_symlink_replaces_the_link():
    t = _tree()
    t.nodes["d2/old"] = t._node("symlink", target="d1/target")
    errno, tree = _rename(t, "d1/link", "d2/old")
    assert errno == 0
    assert tree["d2/old"]["type"] == "symlink"
    # The link that was there is gone -- replaced, not followed.
    assert tree["d1/target"]["size"] == 100, "the target was left alone"


def test_renaming_a_file_onto_a_file_replaces_the_destination():
    errno, tree = _rename(_tree(), "d1/target", "d2/old")
    assert errno == 0
    assert "d1/target" not in tree
    assert tree["d2/old"]["size"] == 100, "the source's inode took the name"
