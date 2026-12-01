"""Two calls change a file's bytes without being called "write".

Both of these raised a finding against a guest that behaved correctly, and
both were the *oracle's* blind spots rather than the kernel's:

`openat(..., O_TRUNC)`
    An open with O_TRUNC empties the file as it opens it. The privilege
    check only looked for calls whose *name* means "write", so the round
    that truncated a 100-byte file down to 0 was a round in which "no write
    to it succeeded" -- and the check then raised a horizontal privilege
    escalation (dedup priv:5776f4b8a748) against a change the check itself
    had failed to see.

`fallocate(fd, 0, offset, length)`
    The plain allocate reserves blocks and the file grows to cover them.
    The guest's `fallocate(fd, 0, 0, 4096)` left a 100-byte file 4096 bytes
    long; the model kept it at 100, so the L3 size check reported "size
    /d1/a_rw: 4096 != 100" (dedup integrity:f29bccb07870) -- a mismatch the
    kernel never made.

Both are checked here against the model directly, because the symptom
(the finding) is several layers above the model and a test at that layer
would only pin the symptom.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import syscalls as S  # noqa: E402
from oracle.model import replay  # noqa: E402
from oracle.model.shadow import shadow_tree  # noqa: E402
from oracle.model.tree import Tree  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402

O_WRONLY = 0o1
O_TRUNC = 0o1000
AT_FDCWD = -100


def _tree(size=100):
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/x"] = t._node("file", size=size, mode=0o644)
    return t


def _kernel_trace(prog, rep, rets):
    """The trace the shadow replay reads: one row per op, as the kernel said.

    The shadow tree is rebuilt from the *kernel's* answers, so the trace
    has to be the kernel's. Here the model and the kernel are assumed to
    agree -- that is the point of the test -- so the model's own errno
    prediction with the given return values is the kernel's answer.
    """
    return [{"name": sc.name, "errno": e, "ret": r}
            for sc, e, r in zip(prog.syscalls, rep.expects, rets)]


def test_an_open_with_o_trunc_empties_the_file():
    """The model has to see the truncation, or the round looks untouched."""
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(O_WRONLY | O_TRUNC), Arg.lit(0o644)], fd))
    rep = replay(p, t)
    assert rep.expects == [0]
    assert rep.final_tree["d1/x"]["size"] == 0


def test_an_open_without_o_trunc_leaves_the_size_alone():
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(O_WRONLY), Arg.lit(0o644)], fd))
    rep = replay(p, t)
    assert rep.expects == [0]
    assert rep.final_tree["d1/x"]["size"] == 100


def test_the_plain_allocate_grows_the_file():
    """fallocate(fd, 0, 0, 4096) on a 100-byte file leaves it 4096 long."""
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(2), Arg.lit(0o644)], fd))
    p.syscalls.append(Syscall(S.NR["fallocate"], "fallocate",
                              [Arg.var(fd), Arg.lit(0), Arg.lit(0),
                               Arg.lit(4096)], -1))
    rep = replay(p, t)
    assert rep.expects == [0, 0]
    assert rep.final_tree["d1/x"]["size"] == 4096


def test_an_allocate_inside_the_file_does_not_shrink_it():
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(2), Arg.lit(0o644)], fd))
    p.syscalls.append(Syscall(S.NR["fallocate"], "fallocate",
                              [Arg.var(fd), Arg.lit(0), Arg.lit(0),
                               Arg.lit(64)], -1))
    rep = replay(p, t)
    assert rep.expects == [0, 0]
    assert rep.final_tree["d1/x"]["size"] == 100


def test_the_shadow_tree_agrees_with_the_model_about_the_allocate():
    """The L3 size check compares the guest against the *shadow* tree.

    A model that grew the file while the shadow tree did not would leave
    the two disagreeing, and the check would report a mismatch neither side
    made.
    """
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(2), Arg.lit(0o644)], fd))
    p.syscalls.append(Syscall(S.NR["fallocate"], "fallocate",
                              [Arg.var(fd), Arg.lit(0), Arg.lit(0),
                               Arg.lit(4096)], -1))
    rep = replay(p, t)
    shadow = shadow_tree(p, rep.base, _kernel_trace(p, rep, [3, 0]))
    assert shadow is not None
    assert shadow.nodes["d1/x"]["size"] == 4096
    assert shadow.nodes["d1/x"]["size"] == rep.final_tree["d1/x"]["size"]


def test_the_shadow_tree_agrees_about_the_truncating_open():
    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(O_WRONLY | O_TRUNC), Arg.lit(0o644)], fd))
    rep = replay(p, t)
    shadow = shadow_tree(p, rep.base, _kernel_trace(p, rep, [3]))
    assert shadow is not None
    assert shadow.nodes["d1/x"]["size"] == 0


def test_the_privilege_check_sees_a_truncating_open_as_a_write():
    """The check that raised the false escalation has to see the write.

    `_successful_write_paths` is what the privilege check asks "did
    anything write this file". An open with O_TRUNC has to be in the answer.
    """
    from oracle.checks.l3_privilege import _successful_write_paths

    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(O_WRONLY | O_TRUNC), Arg.lit(0o644)], fd))
    rep = replay(p, t)

    class R:
        ops = p.syscalls
        prog = p
        trace = [{"errno": 0, "ret": 3}]
        fixture = None

    wrote = _successful_write_paths(R())
    assert wrote, "a truncating open is a write the check has to see"
    assert any("d1/x" in w for w in wrote), wrote


def test_the_privilege_check_does_not_invent_a_write_from_a_plain_open():
    from oracle.checks.l3_privilege import _successful_write_paths

    t = _tree()
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    fd = p.new_var()
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(path),
                               Arg.lit(O_WRONLY), Arg.lit(0o644)], fd))
    rep = replay(p, t)

    class R:
        ops = p.syscalls
        prog = p
        trace = [{"errno": 0, "ret": 3}]
        fixture = None

    assert not _successful_write_paths(R())
