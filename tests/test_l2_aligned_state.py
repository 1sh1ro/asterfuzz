"""L2 must stop speaking once the model and the guest may have diverged.

The L2 cutoff used to ask one question: did the *model's* state move? That
is the wrong question on its own. A call the model predicted to fail and the
guest performed moves the guest's filesystem and not the model's, and the
two have then diverged even though the model's fingerprint never changed.

Two failures came out of that, both found on synthetic traces:

  * The model created a directory, the guest answered ENOSYS. L2 skipped the
    creation call -- ENOSYS is a gap, not a wrong answer -- and then reported
    the following ordinary `stat -> ENOENT` as `stat:0:2`. The guest never
    created the directory, so the model's tree had a name the guest's did
    not, and the model's ENOENT was right. The desynchronisation marker was
    never set.
  * The model predicted EACCES for a directory creation and the guest
    succeeded. L2 reported the initial mismatch and then a second mismatch on
    the following `stat`. The model had changed nothing on its side, so its
    fingerprint did not trigger a cutoff, and the second finding was
    arithmetic on a fiction.

The cutoff now counts effects on either side: the model's `mutating` flag
says which calls could have changed state if they had succeeded, and a
divergence on one of those cuts the run off.

The first supported mismatch is kept. Everything after the cutoff is
silence, not a verdict.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.checks.l2_errno import find_divergence  # noqa: E402
from oracle.model import SysReplay, Tree  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402
from oracle import syscalls as S  # noqa: E402

AT_FDCWD = (1 << 64) - 100


class _Round:
    def __init__(self, ops, trace, model):
        self.ops = ops
        self.trace = trace
        self.model = model



def _tree():
    """A tree where the directory already exists.

    `mkdirat` on an existing name is EEXIST whatever the caller's
    privileges, so the model predicts a failure without depending on a
    permission rule. The guest creates it anyway: the model's tree has no
    such name and the guest's does.
    """
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/new"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    return t
def _program():
    """A directory creation the model will refuse, then a stat of it."""
    p = Program(buffers=False)
    path = p.new_path_str("d1/new")
    p.syscalls = [
        Syscall(S.NR["mkdirat"], "mkdirat",
                [Arg.lit(AT_FDCWD), Arg.var(path), Arg.lit(0o755)], -1),
        Syscall(S.NR["statx"], "statx",
                [Arg.lit(AT_FDCWD), Arg.var(path), Arg.lit(0),
                 Arg.lit(0x1000), Arg.lit(0)], -1),
    ]
    return p, p.syscalls


def _replay(p):
    return SysReplay(p, base=_tree()).replay()


def test_the_guest_performed_a_call_the_model_predicted_would_fail():
    """The model predicted a failure, the guest created the directory.

    The model's own state never moved, so the old cutoff did not fire, and
    L2 went on to report the following `stat` as a second finding.
    """
    p, ops = _program()
    model = _replay(p)
    # The model says the directory cannot be created.
    assert model.expects[0] != 0, model.expects
    # The guest created it anyway, and then found it.
    trace = [{"errno": 0, "ret": 0}, {"errno": 0, "ret": 0}]
    findings, stop_at = find_divergence(_Round(ops, trace, model))
    assert len(findings) == 1, findings
    assert findings[0]["dedup"].startswith("mkdirat:")
    # The cutoff fired, so the `stat` was never judged.
    assert stop_at == 0, stop_at


def test_the_guest_answered_enosys_where_the_model_created_a_directory():
    """ENOSYS is a gap, not a wrong answer -- but the guest did not perform
    the call the model did, so the states may have diverged."""
    p, ops = _program()
    model = _replay(p)
    trace = [{"errno": 38, "ret": -38},      # ENOSYS
             {"errno": 2, "ret": -2}]        # ENOENT
    findings, stop_at = find_divergence(_Round(ops, trace, model))
    # The creation call itself is not a finding: ENOSYS is a gap.
    assert findings == [], findings
    # But the cutoff fired, so the `stat` was never judged.
    assert stop_at == 0, stop_at


def test_the_first_supported_mismatch_is_kept():
    p, ops = _program()
    model = _replay(p)
    trace = [{"errno": 0, "ret": 0}, {"errno": 0, "ret": 0}]
    findings, _ = find_divergence(_Round(ops, trace, model))
    assert len(findings) == 1
    assert "model state differs from here on" in findings[0]["detail"]


def test_a_pure_query_divergence_does_not_cut_the_run_off():
    """A divergence on a call that changes nothing is a local fact: report
    it and keep going."""
    p = Program(buffers=False)
    path = p.new_path_str("d1/x")
    p.syscalls = [
        Syscall(S.NR["statx"], "statx",
                [Arg.lit(AT_FDCWD), Arg.var(path), Arg.lit(0),
                 Arg.lit(0x1000), Arg.lit(0)], -1),
        Syscall(S.NR["statx"], "statx",
                [Arg.lit(AT_FDCWD), Arg.var(path), Arg.lit(0),
                 Arg.lit(0x1000), Arg.lit(0)], -1),
    ]
    model = _replay(p)
    # The model says ENOENT for a path that is not in the tree; the guest
    # says EACCES, because `d1` is not readable by uid 1000.
    assert model.expects[0] == 2, model.expects
    trace = [{"errno": 13, "ret": -13}, {"errno": 13, "ret": -13}]
    findings, stop_at = find_divergence(_Round(p.syscalls, trace, model))
    assert len(findings) == 2, findings
    assert stop_at == -1, stop_at


def test_the_model_knows_which_calls_can_change_state():
    from oracle.model.mutators import is_mutating
    for name in ("mkdirat", "unlinkat", "openat", "close", "setresuid",
                 "write", "renameat2", "fchmod"):
        assert is_mutating(name), name
    for name in ("statx", "read", "getpid", "lseek"):
        assert not is_mutating(name), name
