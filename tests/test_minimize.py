"""The reducer's search logic, with a fake boot underneath.

Every real step of `tools/minimize.py` costs one QEMU boot, so the tests here
replace the boot with a predicate: a program "still reproduces" if it contains
every op named in `required`. That keeps the search itself (which deletions to
try, in what order, when to stop, when to refuse) under test without boots.

The parts that touch real programs -- deserialize/serialize round trip, the
oracle's signature shape -- are exercised against the in-repo canary cases,
which need no image.
"""
import sys

sys.path.insert(0, ".")

from tools.minimize import minimize, signatures_of  # noqa: E402


class FakeProgram:
    """The slice of Program the reducer uses: clone(), .syscalls."""

    def __init__(self, names):
        self.syscalls = [type("Op", (), {"name": n})() for n in names]

    def clone(self):
        return FakeProgram([op.name for op in self.syscalls])


class FakeRunner:
    def __init__(self, required, budget=None):
        self.required = set(required)
        self.boots = 0
        self.budget = budget

    def run(self, prog):
        self.boots += 1
        names = {op.name for op in prog.syscalls}
        return ({"sig:x"} if self.required <= names else set()), 0.0


def names_of(prog):
    return [op.name for op in prog.syscalls]


def test_signatures_of_is_the_dedup_keys():
    findings = [{"dedup": "a:1:0", "kind": "errno"},
                {"dedup": "b:2:0", "kind": "integrity"}]
    assert signatures_of(findings) == {"a:1:0", "b:2:0"}
    assert signatures_of([]) == set()


def test_keeps_only_what_the_signature_needs():
    prog = FakeProgram(["noise", "critical", "noise2"])
    runner = FakeRunner({"critical"})
    best, log = minimize(prog, {"sig:x"}, runner, max_boots=50)
    assert names_of(best) == ["critical"]
    assert runner.boots <= 50


def test_removes_surrounding_noise_including_after_the_essential_op():
    """The pass walks ops backwards, so tail noise goes first; the result must
    still contain the essential op wherever it started."""
    prog = FakeProgram(["a", "b", "critical", "c", "d"])
    best, _ = minimize(prog, {"sig:x"}, FakeRunner({"critical"}), max_boots=50)
    assert names_of(best) == ["critical"]


def test_stops_when_a_full_pass_changes_nothing():
    prog = FakeProgram(["critical"])
    runner = FakeRunner({"critical"})
    best, _ = minimize(prog, {"sig:x"}, runner, max_boots=50)
    # The only deletion available is the essential op itself; it fails, the
    # pass ends, and no second pass is spent confirming that.
    assert runner.boots == 1
    assert names_of(best) == ["critical"]


def test_respects_the_boot_budget():
    prog = FakeProgram([f"n{i}" for i in range(40)] + ["critical"])
    runner = FakeRunner({"critical"})
    best, log = minimize(prog, {"sig:x"}, runner, max_boots=10)
    assert runner.boots == 10
    assert len(best.syscalls) < len(prog.syscalls)


def test_every_logged_decision_is_a_real_boot():
    prog = FakeProgram(["x", "critical", "y"])
    runner = FakeRunner({"critical"})
    _, log = minimize(prog, {"sig:x"}, runner, max_boots=50)
    assert len(log) == runner.boots
    for _idx, _name, keep, n_after, _dur in log:
        assert isinstance(keep, bool)
        # n_after is the candidate's size, i.e. one less than before.
        assert n_after >= 0
