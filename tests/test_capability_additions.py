"""Regressions for the 1sh1ro capability additions.

Each test pins an observable behaviour, not an implementation detail:
a high uid can be generated, RENAME_EXCHANGE is judged against Linux,
opening a socket inode predicts ENXIO, and metadata drift on an untouched
path is reported.
"""
import random

from oracle import syscalls as S
from oracle.generator import Generator
from oracle.model import E_NXIO, RENAME_EXCHANGE, Tree, replay
from oracle.program import Arg, Program, Syscall
from oracle.checks.l3_metadata import metadata_drift


def test_generator_can_emit_high_uids():
    g = Generator(random.Random(7), operators=[])
    seen = set()
    for _ in range(400):
        sc = g.make_syscall(Program(buffers=False), "chown")
        if sc is None:
            continue
        for a in sc.args[1:]:
            if not a.is_variable:
                seen.add(a.value)
    assert any(v >= (1 << 31) for v in seen), seen


def test_rename_exchange_is_in_the_generator_flag_pool():
    assert any(v == RENAME_EXCHANGE for _, v in S.RENAME_FLAGS)


def test_open_of_socket_inode_predicts_enxio():
    t = Tree()
    t.nodes["sock"] = t._node("sock", uid=1000, mode=0o664)
    p = Program(buffers=False)
    sp = p.new_path_str("sock")
    p.syscalls.append(Syscall(S.NR["openat"], "openat",
                              [Arg.lit(S.AT_FDCWD), Arg.var(sp),
                               Arg.lit(0o2), Arg.lit(0)], -1))
    assert replay(p, t).expects == [E_NXIO]


def test_metadata_drift_on_untouched_path_is_reported():
    class R:
        pre_ls = {"/a": {"mode": "rw-r--r--", "uid": "1000", "gid": "1000"}}
        real_ls = {"/a": {"mode": "rw-------", "uid": "1000", "gid": "1000"}}
        prog = Program(buffers=False)
        ops = []

    assert any("metadata /a: mode" in x for x in metadata_drift(R()))


def test_explicit_chmod_is_not_reported_as_drift():
    class R:
        pre_ls = {"/a": {"mode": "rw-r--r--", "uid": "1000", "gid": "1000"}}
        real_ls = {"/a": {"mode": "rw-------", "uid": "1000", "gid": "1000"}}
        prog = Program(buffers=False)
        ops = []

    p = R.prog
    a = p.new_path_str("a")
    R.ops = [Syscall(S.NR["chmod"], "chmod",
                     [Arg.var(a), Arg.lit(0o600)], -1)]
    assert metadata_drift(R()) == []
