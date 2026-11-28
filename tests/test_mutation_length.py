"""Length must converge under mutation, not drift to the ceiling (#74).

The structural mutator is the only thing standing between a lineage and
MAX_SYSCALLS. These tests drive the real `Generator.mutate` and look at the
length it produces, not at the weights it reads.
"""
import copy
import random
import statistics

from runner import generator as G


def _child(gen, p):
    c = copy.deepcopy(p)
    gen.mutate(c)
    return c


def test_a_lineage_settles_below_the_ceiling():
    """40 generations from an 8-call seed must not reach MAX_SYSCALLS.

    Before #74 the same lineage read 8, 28, 29, 70, 70, 96, 96, ... : the
    ceiling by generation 5. The equilibrium is a property of the operator
    mix, so this is the test that pins it.
    """
    gen = G.Generator(random.Random(101))
    p = gen.generate(n_ops=8, uid=0)
    lens = []
    for _ in range(40):
        p = _child(gen, p)
        lens.append(len(p.syscalls))
    assert max(lens) < G.MAX_SYSCALLS, lens
    assert statistics.median(lens) <= 48, lens


def test_long_lineage_equilibrium_is_not_pinned_by_the_cap():
    """A 400-generation lineage ends near the equilibrium, not at the cap.

    p90 of the equilibrium is checked across seeds so the test does not
    depend on one lucky draw.
    """
    finals = []
    for seed in range(12):
        gen = G.Generator(random.Random(seed))
        p = gen.generate(n_ops=8, uid=0)
        for _ in range(400):
            p = _child(gen, p)
        finals.append(len(p.syscalls))
    finals.sort()
    assert finals[-1] < G.MAX_SYSCALLS, finals
    assert finals[int(0.9 * len(finals)) - 1] <= 48, finals


def test_one_add_cannot_double_a_program():
    """The add batch is bounded: one edit must not turn 30 calls into 60."""
    gen = G.Generator(random.Random(7))
    p = gen.generate(n_ops=30, uid=0)
    before = len(p.syscalls)
    growth = []
    for _ in range(60):
        c = copy.deepcopy(p)
        label = gen.mutate_sequence(c)
        if label.startswith("add+"):
            growth.append(len(c.syscalls) - before)
    assert growth, "add never fired in 60 structural edits"
    assert max(growth) <= 6, growth


def test_one_delete_removes_a_fraction_and_keeps_min():
    """Delete undoes a share of the program and never goes below MIN_SYSCALLS."""
    gen = G.Generator(random.Random(11))
    p = gen.generate(n_ops=40, uid=0)
    removed = []
    for _ in range(60):
        c = copy.deepcopy(p)
        label = gen.mutate_sequence(c)
        if label.startswith("delete-"):
            removed.append(len(p.syscalls) - len(c.syscalls))
            assert len(c.syscalls) >= G.MIN_SYSCALLS
    assert removed, "delete never fired in 60 structural edits"
    # 15% of 40 is 6; allow the rounding but not "one".
    assert statistics.median(removed) >= 4, removed


def test_min_length_program_never_shrinks_below_min():
    """Whatever operator fires, a program at MIN_SYSCALLS never gets shorter."""
    gen = G.Generator(random.Random(3))
    p = gen.generate(n_ops=G.MIN_SYSCALLS, uid=0)
    deletes = 0
    for _ in range(200):
        c = copy.deepcopy(p)
        label = gen.mutate_sequence(c)
        deletes += label.startswith("delete")
        assert len(c.syscalls) >= G.MIN_SYSCALLS, (label, len(c.syscalls))
    assert deletes, "delete never fired in 200 structural edits"
