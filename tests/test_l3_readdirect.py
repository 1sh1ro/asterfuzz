"""O_DIRECT and a buffered read of the same file range must agree.

The exFAT driver computes an O_DIRECT block's physical address as
`cluster_id * cluster_size` instead of `cluster_to_off(cluster_id)`. On
upstream f540f1254 the same 4 KB page of one file read back as
`b04b206b..` buffered and `348a9791..` through O_DIRECT, and no model-free
check could say so because both bytes are the kernel's answer and there is
no exFAT model to expect either. `l3.read-consistency` needs no expectation:
the two answers are about the same range and differ.

These tests pin what it must and must not report.
"""
import hashlib
import sys

sys.path.insert(0, ".")

from oracle.checks.l3_readdirect import (              # noqa: E402
    ReadConsistencyOracle, read_observations)
from oracle.program import Arg, Program, Syscall        # noqa: E402
from oracle.syscalls import SYSCALLS                    # noqa: E402

PATH = "D1/SUB/DEEP"
O_DIRECT = 0o40000


def _digest(seed):
    return hashlib.md5(bytes([seed]) * 256).hexdigest()


def _program(reads, openings):
    """Open PATH once per (flags, [(offset, ret, digest)]) in `openings`.

    Each descriptor is referenced by its literal number, the way the kernel
    handed it back, so the oracle resolves it through the fd table rather
    than through a shared variable.
    """
    p = Program()
    buf = p.new_var("buf", 3, 4096, b"\0" * 4096)
    ops, trace = [], []
    for flags, reads_this_fd in openings:
        fd = 3 + len(trace)
        ops.append(Syscall(SYSCALLS["openat"].nr, "openat",
                           [Arg.lit(-100), Arg.var(p.new_str(PATH)),
                            Arg.lit(flags), Arg.lit(0)], -1))
        trace.append({"name": "openat", "ret": fd, "errno": 0, "md5": None})
        for offset, ret, digest in reads_this_fd:
            ops.append(Syscall(SYSCALLS["pread64"].nr, "pread64",
                               [Arg.lit(fd), Arg.var(buf), Arg.lit(4096),
                                Arg.lit(offset)]))
            trace.append({"name": "pread64", "ret": ret, "errno": 0,
                          "md5": digest})
        ops.append(Syscall(SYSCALLS["close"].nr, "close", [Arg.lit(fd)]))
        trace.append({"name": "close", "ret": 0, "errno": 0, "md5": None})
    p.syscalls = ops
    r = type("R", (), {})()
    r.prog, r.ops, r.trace = p, ops, trace
    r.hung = r.crashed = False
    return r


def _both_ways(buffered, direct):
    return _program(None, ((0, buffered), (O_DIRECT, direct)))


def test_a_disagreeing_range_is_reported_with_both_digests():
    r = _both_ways([(0, 4096, _digest(0x11)), (4096, 4096, _digest(0x22))],
                   [(0, 4096, _digest(0x99)), (4096, 4096, _digest(0x22))])
    f = ReadConsistencyOracle().check(r)
    assert len(f) == 1
    assert f[0]["dedup"].startswith("readdirect:")
    assert PATH in f[0]["detail"] and "@0+256" in f[0]["detail"]
    assert _digest(0x11)[:8] in f[0]["detail"]
    assert _digest(0x99)[:8] in f[0]["detail"]
    # The agreeing second page is not in the message.
    assert "@4096" not in f[0]["detail"]


def test_identical_reads_are_silent():
    r = _both_ways([(0, 4096, _digest(0x11))], [(0, 4096, _digest(0x11))])
    assert ReadConsistencyOracle().check(r) == []


def test_a_range_read_only_one_way_is_not_a_claim():
    r = _program(None, ((0, [(0, 4096, _digest(0x11))]),))
    assert read_observations(r) and not ReadConsistencyOracle().check(r)


def test_reads_that_covered_different_windows_are_not_the_same_claim():
    # Buffered returns 4096 bytes, O_DIRECT returns 100. The digests are over
    # 256 and 100 bytes respectively and cannot be shortened to compare, so
    # the pair says nothing -- even though the bytes they share differ here.
    buffered = hashlib.md5(b"\xaa" * 256).hexdigest()
    direct = hashlib.md5(b"\xbb" * 100).hexdigest()
    r = _both_ways([(0, 4096, buffered)], [(0, 100, direct)])
    assert ReadConsistencyOracle().check(r) == []


def test_two_short_reads_of_the_same_window_still_compare():
    # Both sides return 100: same window, so the digests are comparable and
    # the disagreement is reported at that window.
    r = _both_ways([(0, 100, _digest(0x11))], [(0, 100, _digest(0x99))])
    f = ReadConsistencyOracle().check(r)
    assert len(f) == 1 and "@0+100" in f[0]["detail"]


def test_the_opening_flags_decide_direct_not_the_read():
    r = _both_ways([(0, 4096, _digest(1))], [(0, 4096, _digest(1))])
    assert [o[5] for o in read_observations(r)] == [False, True]


def test_a_hung_boot_is_not_judged():
    r = _both_ways([(0, 4096, _digest(1))], [(0, 4096, _digest(2))])
    r.hung = True
    assert not ReadConsistencyOracle().applies(r)
