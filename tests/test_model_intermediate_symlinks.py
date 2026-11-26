"""The model resolves a path's symlinks, not just its last component.

The kernel walks a path left to right and follows an *interior* symlink
before it walks the rest of the path. The model followed only the last
component, so any path that went through a link named a directory was
answered against the link's own type.

Measured on Linux 5.15, with `d1/link -> /tmp/ddtest/d2/sub`:

    mkdirat(rfd, "d1/link/b")    -> 0, creates d2/sub/b
    mkdirat(rfd, "d1/link/../b") -> 0, creates d2/b
    mkdirat(rfd, "d1/link/sub/c") -> ENOENT

The model answered ENOTDIR for the first two and created d1/b for the
third -- one divergence per spelling, all of them invented here.

The `..` is the harder half: it applies to the directory the link named,
not to the component before the link, so it cannot be collapsed
lexically before the link has been followed. `paths.join` keeps the '..'
and the walk resolves it.
"""
from oracle import syscalls as S
from oracle.model import SysReplay, Tree, E_NOENT, E_OK
from oracle.program import Program, Arg, Syscall

AT_FDCWD = (1 << 64) - 100


class P(str):
    """A marker for "mint a STRING variable holding this path"."""


def _tree():
    """d1/link -> d2/sub, both directories, as the Linux probe had them."""
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=0, gid=0)
    t.nodes["d2"] = t._node("dir", mode=0o755, uid=0, gid=0)
    t.nodes["d2/sub"] = t._node("dir", mode=0o755, uid=0, gid=0)
    t.nodes["d1/link"] = t._node("symlink", mode=0o777, uid=0, gid=0,
                                 target="/d2/sub")
    return t


def _mkdirat(tree, path):
    p = Program()
    v = p.new_path_str(path)
    p.syscalls = [Syscall(S.NR["mkdirat"], "mkdirat",
                          [Arg.lit(AT_FDCWD), Arg.var(v), Arg.lit(0o755)])]
    r = SysReplay(p)
    r.t = tree
    out = r.replay()
    return out.expects[0], tree


def test_a_path_through_a_link_lands_inside_the_target():
    """d1/link/b creates the entry inside the directory the link named."""
    tree = _tree()
    errno, tree = _mkdirat(tree, "d1/link/b")
    assert errno == E_OK
    assert "d2/sub/b" in tree.nodes, sorted(tree.nodes)
    assert "d1/b" not in tree.nodes, sorted(tree.nodes)


def test_a_dotdot_after_a_link_applies_to_the_link_target():
    """d1/link/../b creates d2/b, not d1/b.

    The '..' applies to the directory the link named (d2/sub), so its
    parent is d2 -- not the directory that holds the link.
    """
    tree = _tree()
    errno, tree = _mkdirat(tree, "d1/link/../b")
    assert errno == E_OK
    assert "d2/b" in tree.nodes, sorted(tree.nodes)
    assert "d1/b" not in tree.nodes, sorted(tree.nodes)


def test_a_missing_component_after_a_link_is_enoent():
    """d1/link/sub/c: d2/sub has no subdirectory, so the name is missing."""
    tree = _tree()
    errno, _ = _mkdirat(tree, "d1/link/sub/c")
    assert errno == E_NOENT
