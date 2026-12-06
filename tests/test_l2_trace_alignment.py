"""The L2 declines a round whose trace cannot be lined up with the program.

Two observations that contradict each other are not a divergence, and a
trace row that names another call is not this call's answer. Both used to be
judged: `parse_sx` kept the last line for a repeated index, and the model
comparison read `row["errno"]` without looking at `row["name"]` at all.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import oracle as OR  # noqa: E402
from oracle.checks.l2_errno import ErrnoMatrixOracle, find_divergence  # noqa: E402
from oracle.model import Tree  # noqa: E402
from oracle.program import Program, Syscall  # noqa: E402


def _round(console, prog, model):
    """A Round built the way `oracle.check` builds one.

    `Round.ops` is `prog.syscalls`, so the program has to be the one the
    trace was printed for -- passing a separate op list would judge a
    different program than the console describes.
    """
    trace = OR.parse_sx(console, len(prog.syscalls))
    return OR.Round("", prog, model, True, None, None, None, False,
                    False, -1, trace, trace_ambiguous=OR.trace_is_ambiguous(trace))


class _Model:
    """Just enough of the replay result for the comparison loop."""

    def __init__(self, expects, mutating=None):
        self.enabled = [True] * len(expects)
        self.stateful = [True] * len(expects)
        self.mutating = mutating or [False] * len(expects)
        self.expects = list(expects)


def _prog(names):
    p = Program(buffers=False)
    p.syscalls = [Syscall(0, n, []) for n in names]
    return p


def _console(rows):
    """One `[SX i] name r=ret e=errno` line per row."""
    return "".join(
        f"[SX {i}] {name} r={ret} e={errno}\n"
        for i, (name, ret, errno) in enumerate(rows)
    )


def test_a_repeated_index_marks_the_trace_ambiguous():
    """Two lines for one index are two observations, not one."""
    console = "[SX 0] mount r=0 e=0\n[SX 1] openat r=3 e=0\n[SX 1] openat r=-2 e=2\n"
    trace = OR.parse_sx(console, 2)
    assert trace[0]["name"] == "mount"
    assert trace[1]["ret"] == 3, "the first observation is kept, not the last"
    assert trace[1]["ambiguous"] is True
    assert OR.trace_is_ambiguous(trace)


def test_an_unambiguous_trace_is_not_marked():
    console = "[SX 0] mount r=0 e=0\n[SX 1] openat r=3 e=0\n"
    assert not OR.trace_is_ambiguous(OR.parse_sx(console, 2))


def test_l2_declines_an_ambiguous_trace():
    """The gate closes: there is no single observation to compare against."""
    prog = _prog(["mount", "openat"])
    console = "[SX 0] mount r=0 e=0\n[SX 1] openat r=3 e=0\n[SX 1] openat r=-2 e=2\n"
    r = _round(console, prog, _Model([0, 0]))
    assert r.trace_ambiguous is True
    assert ErrnoMatrixOracle().applies(r) is False


def test_a_misnamed_row_stops_the_comparison():
    """A row that names another call is not this call's answer."""
    prog = _prog(["mount", "openat", "close"])
    console = _console([
        ("mount", 0, 0),
        ("close", 0, 0),      # the program's op 1 is openat
        ("close", 0, 0),
    ])
    r = _round(console, prog, _Model([0, 0, 0]))
    findings, stop_at = find_divergence(r)
    assert findings == [], findings
    assert stop_at == 1, "the model stops claiming at the misaligned call"


def test_the_unknown_name_is_accepted():
    """`?` means "executed, no name for this number" -- not a mismatch."""
    prog = _prog(["mount", "openat"])
    console = _console([("?", 0, 0), ("openat", 3, 0)])
    r = _round(console, prog, _Model([0, 0]))
    findings, stop_at = find_divergence(r)
    assert findings == [], findings
    assert stop_at == -1


def test_compared_counts_the_aligned_calls():
    """`compared` is the work; `applied` is only the gate."""
    prog = _prog(["mount", "openat"])
    console = _console([("mount", 0, 0), ("openat", 3, 0)])
    r = _round(console, prog, _Model([0, 0]))
    assert ErrnoMatrixOracle().compared(r) == 2


def test_compared_is_zero_when_the_reference_trace_is_empty():
    """An L2 that passed the gate and lined up nothing says so."""
    prog = _prog(["mount", "openat"])
    console = _console([("mount", 0, 0), ("openat", 3, 0)])
    r = _round(console, prog, _Model([0, 0]))
    r.lkl_trace = []
    assert ErrnoMatrixOracle().applies(r) is True
    assert ErrnoMatrixOracle().compared(r) == 0, (
        "applied but nothing compared -- the report has to distinguish this "
        "from a round where every call matched"
    )
