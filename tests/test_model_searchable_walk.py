"""A missing component does not end the search-permission walk.

The kernel checks the search permission on every directory it *reaches*,
and it reaches the directories above a missing one before it discovers
that the missing one is missing.

Measured on Linux 5.15, as a user who does not own the directory
("/tmp/udA" is mode 0750 and owned by root):

    unlinkat("/tmp/udA/missing/file") -> EACCES (13)
    unlinkat("/tmp/udA/file")         -> EACCES (13)

The model stopped the walk at the missing "missing" component and
answered ENOENT where the kernel answers EACCES -- the campaign's
`unlinkat:2:13` finding.
"""

from oracle.model.syscalls import replay
from oracle.model.tree import Tree
from oracle.program import Arg, Program, Syscall

S_UNLINKAT = 263


def _tree():
    """A tree whose "d3" is mode 03750 and owned by uid 1000.

    The process in these cases is nobody: uid 2037277037, the value a
    program variable holding a path string reads as. That is the uid the
    campaign's failing program ended up with after a setresuid whose
    middle argument was a pathname.
    """
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d3"] = t._node("dir", mode=0o3750, uid=1000, gid=1001)
    return t


def _unlinkat(tree, path):
    """unlinkat(AT_FDCWD, path, 0) as a process that owns nothing.

    The euid is 2037277037 -- the value a program variable holding a
    pathname reads as, which is what the campaign's failing program ended
    up with after a setresuid whose middle argument was a path string.
    It is not root and not uid 1000, so it has no special rights on d3.
    """
    p = Program(buffers=False)
    p.syscalls.append(Syscall(117, "setresuid",
                              [Arg.lit(1000), Arg.lit(2037277037),
                               Arg.lit(1000)], -1))
    idx = p.new_path_str(path)
    p.syscalls.append(Syscall(S_UNLINKAT, "unlinkat",
                              [Arg.lit(-100), Arg.var(idx), Arg.lit(0)], -1))
    r = replay(p, tree)
    return r.expects[-1]

def test_a_missing_leaf_under_an_unsearchable_directory_is_eacces():
    # Linux: unlinkat("/tmp/udA/file") -> EACCES
    assert _unlinkat(_tree(), "d3/file") == 13


def test_a_missing_component_under_a_searchable_directory_is_enoent():
    # d1 is mode 0755 and the root is exempt, so the walk finds nothing
    # to complain about and the name is simply not there.
    assert _unlinkat(_tree(), "d1/missing/file") == 2


def test_a_missing_leaf_under_a_searchable_directory_is_enoent():
    assert _unlinkat(_tree(), "d1/file") == 2
