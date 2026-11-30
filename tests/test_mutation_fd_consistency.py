"""A mutated program's descriptor arguments must name something that exists.

The mutator makes structural edits -- delete a call, duplicate one, split
one, splice a run in from another program -- and havoc arguments. Four of
those edits used to leave the program's descriptor references dangling:

  * `dup` and `split` copied a call's `ret_index` verbatim, so two calls
    wrote the same variable. The second descriptor overwrote the first; the
    first leaked in the guest and vanished from the model's table.
  * `delete` popped a call and nothing else, so every call that named the
    descriptor that call produced named a descriptor nothing opened.
  * `mutate_argument` could turn a descriptor argument into a literal, and
    `_fd_arg` chose from the *end-of-program* descriptor set when rewriting
    a call in the middle, so a call could reference a descriptor the program
    opens dozens of calls later.
  * `splice` pasted a donor run that closes descriptors the receiver owns,
    and re-used the receiver's descriptor variables for descriptors the run
    opens.

Measured on a 20 x 200 lineage: up to 26 descriptor arguments per program
pointed at a variable nothing had opened at that point.

These tests drive the real `Generator.mutate` and assert outcomes, not
implementation details.
"""
import copy
import random

from oracle import syscalls as S
from runner import generator as G


# The calls that produce a descriptor. A variable they write into is a
# descriptor from that point on.
FD_PRODUCERS = ("openat", "open", "creat", "dup", "dup2", "dup3",
                "inotify_init", "inotify_init1")


def _is_producer(sc):
    spec = S.SYSCALLS.get(sc.name)
    return (spec is not None
            and spec.ret in ("fd_any", "fd_file", "fd_dir")
            and sc.ret_index >= 0)


def _open_at(p, pos):
    """The descriptor variables open right before call `pos`.

    A straight replay of the prefix: the program's own calls say which
    descriptors exist at which point.
    """
    live = set()
    for sc in p.syscalls[:pos]:
        if _is_producer(sc):
            live.add(sc.ret_index)
        elif sc.name == "close":
            for a in sc.args:
                if a.is_variable:
                    live.discard(a.index)
    return live


def _dangling(p):
    """Every (call index, argument index) naming a descriptor that is not
    open at that point."""
    out = []
    for k, sc in enumerate(p.syscalls):
        spec = S.SYSCALLS.get(sc.name)
        if spec is None:
            continue
        live = _open_at(p, k)
        for j, a in enumerate(sc.args):
            if j >= len(spec.args) or not a.is_variable:
                continue
            if spec.args[j].kind not in ("FD_ANY", "FD_FILE", "FD_DIR"):
                continue
            if a.index not in live:
                out.append((k, j, sc.name, a.index))
    return out


def _shared_ret_index(p):
    """Variables written by more than one call."""
    seen = {}
    dup = []
    for sc in p.syscalls:
        if sc.ret_index < 0:
            continue
        if sc.ret_index in seen:
            dup.append(sc.ret_index)
        seen[sc.ret_index] = sc
    return dup


def _literal_fd_args(p):
    out = []
    for k, sc in enumerate(p.syscalls):
        spec = S.SYSCALLS.get(sc.name)
        if spec is None:
            continue
        for j, a in enumerate(sc.args):
            if j >= len(spec.args):
                continue
            if spec.args[j].kind in ("FD_ANY", "FD_FILE", "FD_DIR") \
                    and not a.is_variable:
                out.append((k, j, sc.name))
    return out


def _lineage(seeds=6, generations=200):
    """Programs produced by the real mutator, one per generation."""
    out = []
    for seed in range(seeds):
        gen = G.Generator(random.Random(seed))
        p = gen.generate(n_ops=8, uid=0)
        for _ in range(generations):
            c = copy.deepcopy(p)
            gen.mutate(c)
            out.append(c)
            p = c
    return out


def test_no_descriptor_argument_names_something_that_is_not_open():
    """The whole point: an fd argument must name a live descriptor."""
    bad = []
    for p in _lineage():
        for item in _dangling(p):
            bad.append(item)
    assert not bad, bad[:10]


def test_no_two_calls_write_the_same_variable():
    """`dup` and `split` used to copy `ret_index` verbatim."""
    bad = []
    for p in _lineage():
        bad.extend(_shared_ret_index(p))
    assert not bad, bad[:10]


def test_a_descriptor_argument_is_never_a_literal():
    """A literal descriptor number has no descriptor behind it."""
    bad = []
    for p in _lineage():
        bad.extend(_literal_fd_args(p))
    assert not bad, bad[:10]


def test_deleting_a_call_that_opens_a_file_leaves_no_dangling_reference():
    """The delete operator, on its own."""
    gen = G.Generator(random.Random(5))
    p = gen.generate(n_ops=12, uid=0)
    deleted = 0
    for _ in range(300):
        c = copy.deepcopy(p)
        label = gen.mutate_sequence(c)
        if label.startswith("delete"):
            deleted += 1
            assert not _dangling(c), _dangling(c)
    assert deleted, "delete never fired in 300 structural edits"


def test_duplicating_a_call_that_opens_a_file_is_skipped():
    """Duplicating it would give two calls the same `ret_index`."""
    gen = G.Generator(random.Random(5))
    p = gen.generate(n_ops=12, uid=0)
    skipped = 0
    for _ in range(300):
        c = copy.deepcopy(p)
        label = gen.mutate_sequence(c)
        if label == "dup-skip":
            skipped += 1
            assert not _shared_ret_index(c), _shared_ret_index(c)
    assert skipped, "dup never skipped a descriptor-producing call"


def test_splicing_a_run_that_closes_a_descriptor_is_skipped():
    """The pasted run would close a descriptor the receiver owns."""
    gen = G.Generator(random.Random(5))
    donor = gen.generate(n_ops=12, uid=0)
    # A run with a close in it.
    donor.syscalls.insert(3, type(donor.syscalls[0])(
        S.NR["close"], "close", [gen._operand(donor, S.SYSCALLS["close"].args[0])],
        -1))
    skipped = 0
    for _ in range(200):
        c = gen.generate(n_ops=12, uid=0)
        label = gen.splice(c, donor)
        if label == "splice-skip":
            skipped += 1
    assert skipped, "splice never skipped a run containing a close"


def test_fds_open_at_agrees_with_a_straight_replay():
    """The helper the fix rests on must say what a replay says."""
    gen = G.Generator(random.Random(3))
    p = gen.generate(n_ops=10, uid=0)
    # Put a close in the middle of the program.
    p.syscalls.insert(4, type(p.syscalls[0])(
        S.NR["close"], "close", [p.syscalls[0].args[0]], -1))
    for pos in range(len(p.syscalls) + 1):
        assert gen._fds_open_at(p, pos) == _open_at(p, pos), pos
