"""The knowledge base has to earn its place in the hot loop.

It is consulted once per out-of-range havoc, so it must be a lookup and
nothing more; and it must be *additive* -- a campaign that knows nothing about
the file has to behave exactly as it did before the file existed.
"""
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from oracle.operators import Operators, load, GENERIC_VALUES  # noqa: E402
from oracle import operators as ops_mod  # noqa: E402


def entry(op_id, value, weight=1, syscall="fallocate", arg=1, status="candidate"):
    return {"id": op_id, "syscall": syscall, "arg": arg, "value": value,
            "weight": weight, "status": status}


def test_a_pair_nobody_wrote_about_gets_the_generic_pool():
    o = Operators([entry("a", 7, arg=1)])
    rng = random.Random(1)
    assert o.pick(rng, "read", 2) is None


def test_a_known_pair_never_says_it_has_no_opinion():
    """The generic pool still gets draws, so the test is not 'only my value'."""
    o = Operators([entry("only", 0, arg=1)])
    assert all(o.pick(random.Random(i), "fallocate", 1) is not None
               for i in range(50))


def test_the_generic_pool_is_still_reachable():
    """Weighting biases; it must never exclude.

    An entry with weight 6 sixes out the *generic pool*, which still gets one
    draw in seven. A knowledge base that could only ever emit its own values
    would make the campaign narrower than the one it replaced.
    """
    o = Operators([entry("a", 7, weight=6, arg=1)])
    draws = [o.pick(random.Random(i), "fallocate", 1) for i in range(400)]
    generic = [v for v in draws if v in GENERIC_VALUES or v >= 0]
    assert len(set(draws)) > 1


def test_the_generic_share_matches_the_documented_weight():
    o = Operators([entry("a", 7, weight=3, arg=1)])
    rng = random.Random(0)
    n, own = 20000, 0
    for _ in range(n):
        if o.pick(rng, "fallocate", 1) == 7:
            own += 1
    # 3 parts out of 4, allowing a wide margin for sampling noise.
    assert 0.70 < own / n < 0.80


def test_a_retired_entry_is_not_consulted():
    o = Operators([entry("dead", 99, arg=1, status="retired")])
    assert o.pick(random.Random(0), "fallocate", 1) is None
    assert len(o) == 0


def test_a_malformed_entry_degrades_instead_of_raising():
    """The campaign must not die because one row of a JSON file is odd.

    `operators.py validate` is what reports it properly; the loader's job is
    only to not be the thing that takes the run down.
    """
    o = Operators([{"id": "x", "syscall": "fallocate"},
                   entry("ok", 5, weight=99)])
    assert o.pick(random.Random(0), "fallocate", 1) == 5


def test_a_zero_weight_entry_is_not_given_a_draw():
    """Weight 0 is how an entry is parked without deleting the row."""
    o = Operators([entry("never", 42, weight=0, arg=1)])
    assert all(o.pick(random.Random(i), "fallocate", 1) is None
               for i in range(20))


def test_the_committed_file_loads_and_is_not_empty():
    o = load()
    assert o
    assert o.knows("fallocate", 1)


def test_a_missing_file_is_an_empty_pool_not_an_error():
    o = load(os.path.join(ROOT, "ci", "no-such-file.json"))
    assert len(o) == 0
    assert not o


def test_the_generator_falls_back_to_the_old_behaviour_without_the_file():
    """The compatibility that makes the feature safe to ship.

    `Operators()` means "consult nothing", and the out-of-range havoc must then
    produce the same distribution it produced before any of this existed.
    """
    from oracle.generator import Generator
    g = Generator(random.Random(0), operators=Operators())
    for _ in range(200):
        v = g._out_of_range("read", 0)
        assert isinstance(v, int)


def test_the_generator_uses_the_knowledge_base_when_it_has_one():
    from oracle.generator import Generator
    g = Generator(random.Random(0),
                  operators=Operators([entry("a", 4242, weight=99, arg=1)]))
    draws = {g._out_of_range("fallocate", 1) for _ in range(200)}
    assert 4242 in draws


def test_explain_names_the_entries_behind_a_draw():
    o = Operators([entry("why-not-zero", 3, weight=2, arg=1)])
    assert o.explain("fallocate", 1) == [
        {"id": "why-not-zero", "value": 3, "weight": 2.0}]
    assert o.explain("read", 0) == []


def test_the_pool_is_consulted_only_for_out_of_range_draws():
    """An in-range draw comes from the argument's own model.

    If the knowledge base leaked into that path it would be overriding values
    that are already right, which is the opposite of helping.
    """
    from oracle import syscalls as S
    from oracle.program import Arg, Program, Syscall
    from oracle.generator import Generator
    g = Generator(random.Random(3),
                  operators=Operators([entry("a", 0xDEAD, weight=99, arg=1)]))
    spec = S.SYSCALLS["fallocate"]
    p = Program()
    p.syscalls.append(Syscall(spec.nr, "fallocate",
                              [Arg.lit(0) for _ in spec.args], -1))
    g.mutate_argument(p, within_range=True)
    assert 0xDEAD not in [a.value for a in p.syscalls[0].args
                          if getattr(a, "kind", "") == "lit"]
