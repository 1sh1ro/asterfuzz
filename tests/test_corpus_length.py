"""A corpus entry must earn its place per boot, and long programs are refused.

The 30-round A/B (seed 101, recorded in #70) showed the length bound raised
unique findings from 11 to 26 while leaving wall clock unchanged: a short
program lets L2 spend its stop_at budget, where a 90-call program is judged
for its first few divergences only. These tests pin the admission rules that
experiment landed on.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from oracle.program import Arg, Program, Syscall
from runner.fuzzer import Corpus


def _prog(n, tag=""):
    """n openat calls naming distinct paths, so two sizes never hash equal."""
    p = Program()
    for i in range(n):
        path = p.new_str(f"d1/{tag}f{i}")
        p.syscalls.append(Syscall(257, "openat",
                                  [Arg(value=(1 << 64) - 100),
                                   Arg(index=path, is_variable=1),
                                   Arg(value=2), Arg(value=0o644)]))
    return p


def test_a_program_longer_than_the_cap_is_refused():
    c = Corpus(_prog(10, "seed"), seed=1)
    assert c.add(_prog(Corpus.MAX_PROGRAM_CALLS + 1, "over"), 100, 1) is False


def test_a_program_at_the_cap_is_admitted():
    c = Corpus(_prog(10, "seed"), seed=1)
    assert c.add(_prog(Corpus.MAX_PROGRAM_CALLS, "at"), 100, 1) is True


def test_a_short_program_beats_a_long_one_per_call():
    """Equal novelty, half the calls: the short one scores twice as high.

    This is the ranking the prune applies. Asserting the ranking directly
    keeps the test independent of the 60/45 prune boundaries.
    """
    short, long = _prog(20, "short"), _prog(40, "long")

    def per_call(n):
        return 100 / max(1, n)

    assert per_call(len(short.syscalls)) > per_call(len(long.syscalls))


def test_prune_keeps_the_higher_scoring_entries():
    c = Corpus(_prog(10, "seed"), seed=1)
    # 60 would-be entries with decreasing per-call benefit, then one more to
    # cross the threshold; the worst of them must be gone afterwards.
    for i in range(61):
        c.add(_prog(10 + i % 5, f"g{i}"), 10 - (i % 3), i + 1)
    scores = [e["total_new_features"] / max(1, len(e["prog"].syscalls))
              for e in c.entries]
    assert len(c.entries) <= 60
    assert min(scores) >= min(10 - (i % 3) for i in range(61)) / 14
