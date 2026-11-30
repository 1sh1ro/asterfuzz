"""A file's expected length is only as good as the model's reason for it.

`l3.integrity` compared every file's size with a fixed 512-byte tolerance.
That tolerance is right for a size the model can only estimate -- one
inherited from the seed image, or one that came from a transfer whose length
the model could not work out. But it was applied to *every* file, including
the ones whose expected size the model knows outright:

  * `truncate` / `ftruncate` to an explicit length;
  * `write` / `pwrite` of a known buffer at a known offset.

For those, the expectation is exact, and a difference of 100 bytes is a real
persistence bug the oracle was silently ignoring. The comment on the old
constant said "anything larger hides a wrong-length write", which is the
opposite of what the code did for a difference at or below the tolerance.

The tolerance now travels with the expectation: each tree node carries the
slack its own size deserves, and the model's syscall handlers set it.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.checks.l3_integrity import tree_mismatches  # noqa: E402
from oracle.model.tree import (ESTIMATED_SIZE_TOLERANCE,  # noqa: E402
                               EXACT_SIZE_TOLERANCE, Tree)


def _mismatches(want, real):
    """The size mismatches between a model tree and a guest listing."""

    class R:
        pre_ls = real
        real_ls = real
        prog = None
        ops = []
        trace = []
        stop_at = -1
        model = None
        post_image = None

    mism, _want, _shadowed = tree_mismatches(R(), real=real, want_tree=want)
    return [m for m in mism if m.startswith("size ")]


def _tree(size, tol=None):
    t = Tree()
    node = t._node("file", size=size)
    if tol is not None:
        node["size_tol"] = tol
    t.nodes["d1/x"] = node
    return {"/d1/x": node}


def test_an_exact_size_is_compared_exactly():
    """The model's tree says 100 bytes; the guest says 400. That is a bug."""
    want = _tree(100, tol=EXACT_SIZE_TOLERANCE)
    real = {"/d1/x": {"type": "file", "size": 400}}
    assert _mismatches(want, real) == ["size /d1/x: 400 != 100"]


def test_an_exact_size_within_a_block_still_mismatches():
    """The old code hid anything under 512 bytes. A file that should be 100
    bytes and is 400 is not a rounding error."""
    want = _tree(100, tol=EXACT_SIZE_TOLERANCE)
    real = {"/d1/x": {"type": "file", "size": 400}}
    assert len(_mismatches(want, real)) == 1


def test_an_estimated_size_keeps_its_block_tolerance():
    """The tolerance the old code applied everywhere still applies where it
    was meant: a size the model can only estimate."""
    want = _tree(100, tol=ESTIMATED_SIZE_TOLERANCE)
    real = {"/d1/x": {"type": "file", "size": 400}}
    assert _mismatches(want, real) == []


def test_an_estimated_size_beyond_the_block_still_mismatches():
    want = _tree(100, tol=ESTIMATED_SIZE_TOLERANCE)
    real = {"/d1/x": {"type": "file", "size": 4000}}
    assert len(_mismatches(want, real)) == 1


def test_a_node_without_a_tolerance_gets_the_estimated_one():
    """A tree built before the field existed must not compare exactly."""
    want = _tree(100)
    assert "size_tol" in want["/d1/x"]
    real = {"/d1/x": {"type": "file", "size": 400}}
    assert _mismatches(want, real) == []


def test_a_truncate_makes_the_models_size_exact():
    """The end-to-end path: a program's `truncate` states the length, and
    the oracle then compares that length exactly."""
    from oracle import syscalls as S
    from oracle.model import replay
    from oracle.program import Arg, Program, Syscall

    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/x"] = t._node("file", size=8192)

    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    p.syscalls.append(Syscall(S.NR["truncate"], "truncate",
                              [Arg.var(path), Arg.lit(100)], -1))
    rep = replay(p, t)
    assert rep.expects == [0]
    node = rep.final_tree["d1/x"]
    assert node["size"] == 100
    assert node["size_tol"] == EXACT_SIZE_TOLERANCE


def test_a_write_makes_the_models_size_near_exact():
    from oracle import syscalls as S
    from oracle.model import replay
    from oracle.program import Arg, Program, Syscall

    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/x"] = t._node("file", size=0)

    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    buf = p.new_buf()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(S.AT_FDCWD), Arg.var(path),
                               Arg.lit(0o10000000 | 0o100 | 0o1),
                               Arg.lit(0o644)], fd))
    p.syscalls.append(Syscall(S.NR["write"], "write",
                              [Arg.var(fd), Arg.var(buf), Arg.lit(5)], -1))
    rep = replay(p, t)
    node = rep.final_tree["d1/x"]
    assert node["size"] == 5
    assert node["size_tol"] == 1


def test_a_size_inherited_from_the_image_stays_an_estimate():
    """The seed image's lengths are facts about the seed, not predictions."""
    t = Tree()
    node = t._node("file", size=8192)
    assert node["size_tol"] == ESTIMATED_SIZE_TOLERANCE
