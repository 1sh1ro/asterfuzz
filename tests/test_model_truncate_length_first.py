"""The length is checked before the descriptor and before the path.

Both kernels agree on this, and the model had it the other way round.

Measured on Linux 5.15, raw syscalls:

    ftruncate(999, 100)                -> EBADF (9)
    ftruncate(999, -1)                 -> EINVAL (22)
    ftruncate(999, 0xffffffffffff0000) -> EINVAL (22)
    truncate("/no/such/file", -1)       -> EINVAL (22)
    truncate("/no/such/file", 100)      -> ENOENT (2)

Asterinas's `sys_ftruncate` and `sys_truncate` both call `check_length()`
before they touch the file table or resolve the path, so they answer the
same way.

The model checked the descriptor first (`sc_ftruncate`) and the path
first (`sc_truncate`), so a truncate with a negative length on a
descriptor that was never opened came back EBADF, and on a path that was
never created came back ENOENT -- where both kernels say EINVAL. That
was the campaign's `ftruncate:9:22` finding.
"""

import pytest

from oracle.model.syscalls import replay
from oracle.model.tree import Tree
from oracle.program import Arg, Program, Syscall

S_FTRUNCATE = 77
S_TRUNCATE = 76


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/a"] = t._node("file", size=100, mode=0o644)
    return t


def _ftruncate(tree, fd, length):
    """ftruncate(fd, length) against the model."""
    p = Program(buffers=False)
    p.syscalls.append(Syscall(S_FTRUNCATE, "ftruncate",
                              [Arg.lit(fd), Arg.lit(length)], -1))
    return replay(p, tree).expects[0]


def _truncate(tree, path, length):
    """truncate(path, length) against the model."""
    p = Program(buffers=False)
    idx = p.new_path_str(path)
    p.syscalls.append(Syscall(S_TRUNCATE, "truncate",
                              [Arg.var(idx), Arg.lit(length)], -1))
    return replay(p, tree).expects[0]


def test_a_negative_length_beats_a_bad_descriptor():
    # Linux: ftruncate(999, -1) -> EINVAL
    assert _ftruncate(_tree(), 999, -1) == 22


def test_a_negative_length_beats_a_descriptor_that_was_never_opened():
    assert _ftruncate(_tree(), 6, -1) == 22


def test_a_good_length_on_a_bad_descriptor_is_ebadf():
    # Linux: ftruncate(999, 100) -> EBADF
    assert _ftruncate(_tree(), 999, 100) == 9


def test_a_huge_length_is_einval_not_ebadf():
    # Linux: ftruncate(999, 0xffffffffffff0000) -> EINVAL
    assert _ftruncate(_tree(), 999, 0xFFFFFFFFFFFF0000) == 22


def test_a_negative_length_beats_a_path_that_does_not_exist():
    # Linux: truncate("/no/such/file", -1) -> EINVAL
    assert _truncate(_tree(), "no/such/file", -1) == 22


def test_a_good_length_on_a_path_that_does_not_exist_is_enoent():
    # Linux: truncate("/no/such/file", 100) -> ENOENT
    assert _truncate(_tree(), "no/such/file", 100) == 2
