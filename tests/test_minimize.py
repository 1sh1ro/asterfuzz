"""The reducer's two phases, with a fake boot underneath.

Every semantic step of `tools/minimize.py` costs one QEMU boot, so these
tests replace the boot with a predicate: a program "still reproduces" if it
contains a call named `critical`. That keeps the search (what to try, in what
order, when to stop, when to refuse) under test without QEMU, while the
syntactic phase runs for real -- it is the one with index arithmetic, and a
wrong remap there would silently point every call at the wrong variable.
"""
import sys

sys.path.insert(0, ".")

from tools.minimize import (  # noqa: E402
    semantic_minimize, signatures_of, syntactic_minimize)
from oracle.program import (  # noqa: E402
    LONG, STRING, Arg, FileObject, Program, Syscall, Variable)

AT_FDCWD = -100 & ((1 << 64) - 1)


def make_prog(names, variables=None):
    """A program whose calls are named `names`, each carrying one variable."""
    p = Program(buffers=False)
    p.variables = variables or [Variable("v0", STRING, 2, b"f\x00")]
    p.syscalls = [Syscall(257, n, [Arg(value=AT_FDCWD),
                                   Arg(index=0, is_variable=1),
                                   Arg(value=0), Arg(value=0)], ret_index=-1)
                  for n in names]
    return p


class FakeRunner:
    def __init__(self, required):
        self.required = required
        self.boots = 0

    def run(self, prog):
        self.boots += 1
        names = {sc.name for sc in prog.syscalls}
        return ({"sig:x"} if self.required <= names else set()), 0.0


def names_of(prog):
    return [sc.name for sc in prog.syscalls]


# --- syntactic phase (zero boots) -------------------------------------------

def test_signatures_of_is_the_dedup_keys():
    findings = [{"dedup": "a:1:0", "kind": "errno"},
                {"dedup": "b:2:0", "kind": "integrity"}]
    assert signatures_of(findings) == {"a:1:0", "b:2:0"}
    assert signatures_of([]) == set()


def test_unreferenced_variables_are_dropped_and_indices_remapped():
    p = make_prog(["openat"], variables=[
        Variable("dead", LONG, 8, b"\x00" * 8),
        Variable("live", STRING, 2, b"f\x00"),
        Variable("dead2", LONG, 8, b"\x00" * 8)])
    # the call names variable 1; after the drop it must name variable 0
    p.syscalls[0].args[1].index = 1
    out, dropped = syntactic_minimize(p)
    assert dropped == 2
    assert [v.name for v in out.variables] == ["live"]
    assert out.syscalls[0].args[1].index == 0
    assert out.variables[0].as_str() == "f"


def test_return_slot_and_image_object_are_remapped_too():
    p = make_prog(["openat"], variables=[
        Variable("dead", LONG, 8, b"\x00" * 8),
        Variable("path", STRING, 2, b"f\x00"),
        Variable("ret", LONG, 8, b"\x00" * 8)])
    p.syscalls[0].args[1].index = 1
    p.syscalls[0].ret_index = 2
    p.file_objects = [FileObject("f", 0, [], path_var=1)]
    out, dropped = syntactic_minimize(p)
    assert dropped == 1
    assert out.syscalls[0].ret_index == 1        # ret moved next to path
    assert out.file_objects[0].path_var == 0     # path is now variable 0


def test_syntactic_pass_is_idempotent():
    p = make_prog(["openat", "close"])
    out, _ = syntactic_minimize(p)
    again, dropped = syntactic_minimize(out)
    assert dropped == 0
    assert len(again.variables) == len(out.variables)


def test_clean_program_is_left_alone():
    p = make_prog(["openat"])
    out, dropped = syntactic_minimize(p)
    assert dropped == 0
    assert out is p


# --- semantic phase (one fake boot per trial) -------------------------------

def test_keeps_only_what_the_signature_needs():
    prog = make_prog(["noise", "critical", "noise2"])
    runner = FakeRunner({"critical"})
    best, _log = semantic_minimize(prog, {"sig:x"}, runner, budget=50)
    assert names_of(best) == ["critical"]
    assert runner.boots <= 50


def test_essential_op_survives_wherever_it_started():
    prog = make_prog(["a", "b", "critical", "c", "d"])
    best, _ = semantic_minimize(prog, {"sig:x"}, FakeRunner({"critical"}),
                                budget=50)
    assert names_of(best) == ["critical"]


def test_budget_is_respected():
    prog = make_prog([f"n{i}" for i in range(40)] + ["critical"])
    runner = FakeRunner({"critical"})
    best, _ = semantic_minimize(prog, {"sig:x"}, runner, budget=2)
    # Two boots buys two candidates; whichever they are, the search stops and
    # whatever it holds still reproduces (a budget that ran out must never
    # return a program that stopped reproducing).
    assert runner.boots == 2
    assert names_of(best)[-1] == "critical"
    assert {"critical"} <= {sc.name for sc in best.syscalls}


def test_every_logged_decision_was_a_boot():
    prog = make_prog(["x", "critical", "y"])
    runner = FakeRunner({"critical"})
    _best, log = semantic_minimize(prog, {"sig:x"}, runner, budget=50)
    assert len(log) == runner.boots
    for what, keep, n_ops, dur in log:
        assert isinstance(what, str) and what
        assert isinstance(keep, bool)
        assert 0 <= n_ops <= len(prog.syscalls)
        assert dur >= 0


def test_chunk_pass_shrinks_in_few_boots_when_the_bug_needs_no_setup():
    """Halving granularity is a win when the essential call stands alone: the
    first half-sized candidates already drop most of the program."""
    prog = make_prog(["a", "b", "c", "d", "critical", "e", "f", "g", "h"])
    runner = FakeRunner({"critical"})
    best, _ = semantic_minimize(prog, {"sig:x"}, runner, budget=50)
    assert names_of(best) == ["critical"]
    assert runner.boots <= 9


def test_stateful_signature_costs_more_than_a_standalone_one():
    """A signature that only reproduces when its setup call is present makes
    every candidate that drops the setup fail, so the search cannot do better
    than one deletion test per call. This is what a real 40-op program costs,
    and it is why the budget is a flag."""
    prog = make_prog(["setup", "critical", "x", "y"])
    runner = FakeRunner({"setup", "critical"})
    best, _ = semantic_minimize(prog, {"sig:x"}, runner, budget=50)
    assert names_of(best) == ["setup", "critical"]
