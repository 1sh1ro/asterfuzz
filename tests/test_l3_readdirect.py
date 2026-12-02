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


def _program_with_write_between(buffered_digest, direct_digest, write_errno=0):
    """The same range read both ways, with a write in between the two reads."""
    p = Program()
    buf = p.new_var("buf", 3, 4096, b"\0" * 4096)
    wbuf = p.new_var("wbuf", 3, 4096, b"\0" * 4096)
    ops, trace = [], []

    def op(nr, name, args, ret=0, errno=0, md5=None):
        ops.append(Syscall(nr, name, args))
        trace.append({"name": name, "ret": ret, "errno": errno, "md5": md5})

    op(SYSCALLS["openat"].nr, "openat",
       [Arg.lit(-100), Arg.var(p.new_str(PATH)), Arg.lit(0), Arg.lit(0)], ret=3)
    op(SYSCALLS["pread64"].nr, "pread64",
       [Arg.lit(3), Arg.var(buf), Arg.lit(4096), Arg.lit(0)],
       ret=4096, md5=buffered_digest)
    op(SYSCALLS["close"].nr, "close", [Arg.lit(3)])
    op(SYSCALLS["openat"].nr, "openat",
       [Arg.lit(-100), Arg.var(p.new_str(PATH)), Arg.lit(O_DIRECT), Arg.lit(0)],
       ret=4)
    op(SYSCALLS["write"].nr, "write",
       [Arg.lit(4), Arg.var(wbuf), Arg.lit(4096)],
       ret=4096, errno=write_errno)
    op(SYSCALLS["pread64"].nr, "pread64",
       [Arg.lit(4), Arg.var(buf), Arg.lit(4096), Arg.lit(0)],
       ret=4096, md5=direct_digest)
    op(SYSCALLS["close"].nr, "close", [Arg.lit(4)])
    p.syscalls = ops
    r = type("R", (), {})()
    r.prog, r.ops, r.trace = p, ops, trace
    r.hung = r.crashed = False
    return r


def test_a_write_between_the_two_reads_is_not_a_kernel_disagreement():
    # The program wrote the file between the two reads, so the two digests
    # differ because the file changed -- not because the kernel served
    # different bytes for the same request. Reporting that blames the kernel
    # for the program's own write.
    r = _program_with_write_between(_digest(0x11), _digest(0x22))
    assert ReadConsistencyOracle().check(r) == []


def test_a_write_that_failed_between_the_two_reads_still_compares():
    # The write did not happen, so the file's bytes are the same for both
    # reads and the disagreement is the kernel's.
    r = _program_with_write_between(_digest(0x11), _digest(0x22),
                                    write_errno=28)
    f = ReadConsistencyOracle().check(r)
    assert len(f) == 1 and "@0+256" in f[0]["detail"]


def test_a_write_to_another_file_does_not_silence_a_real_disagreement():
    # The write lands on OTHER/FILE, so the bytes of PATH are the same for
    # both reads and the disagreement is still the kernel's.
    p = Program()
    buf = p.new_var("buf", 3, 4096, b"\0" * 4096)
    wbuf = p.new_var("wbuf", 3, 4096, b"\0" * 4096)
    ops, trace = [], []

    def op(nr, name, args, ret=0, errno=0, md5=None):
        ops.append(Syscall(nr, name, args))
        trace.append({"name": name, "ret": ret, "errno": errno, "md5": md5})

    op(SYSCALLS["openat"].nr, "openat",
       [Arg.lit(-100), Arg.var(p.new_str(PATH)), Arg.lit(0), Arg.lit(0)], ret=3)
    op(SYSCALLS["pread64"].nr, "pread64",
       [Arg.lit(3), Arg.var(buf), Arg.lit(4096), Arg.lit(0)],
       ret=4096, md5=_digest(0x11))
    op(SYSCALLS["close"].nr, "close", [Arg.lit(3)])
    op(SYSCALLS["openat"].nr, "openat",
       [Arg.lit(-100), Arg.var(p.new_str("OTHER/FILE")), Arg.lit(0),
        Arg.lit(0)], ret=4)
    op(SYSCALLS["write"].nr, "write",
       [Arg.lit(4), Arg.var(wbuf), Arg.lit(4096)], ret=4096)
    op(SYSCALLS["close"].nr, "close", [Arg.lit(4)])
    op(SYSCALLS["openat"].nr, "openat",
       [Arg.lit(-100), Arg.var(p.new_str(PATH)), Arg.lit(O_DIRECT), Arg.lit(0)],
       ret=5)
    op(SYSCALLS["pread64"].nr, "pread64",
       [Arg.lit(5), Arg.var(buf), Arg.lit(4096), Arg.lit(0)],
       ret=4096, md5=_digest(0x22))
    op(SYSCALLS["close"].nr, "close", [Arg.lit(5)])
    p.syscalls = ops
    r = type("R", (), {})()
    r.prog, r.ops, r.trace = p, ops, trace
    r.hung = r.crashed = False
    f = ReadConsistencyOracle().check(r)
    assert len(f) == 1 and "@0+256" in f[0]["detail"]


def _program_with_steps(steps):
    """Build a round from (nr, name, args, ret, errno, md5) steps."""
    p = Program()
    ops, trace = [], []
    for nr, name, args, ret, errno, md5 in steps:
        ops.append(Syscall(nr, name, args(p)))
        trace.append({"name": name, "ret": ret, "errno": errno, "md5": md5})
    p.syscalls = ops
    r = type("R", (), {})()
    r.prog, r.ops, r.trace = p, ops, trace
    r.hung = r.crashed = False
    return r


def _open(flags, ret):
    return (SYSCALLS["openat"].nr, "openat",
            lambda p: [Arg.lit(-100), Arg.var(p.new_str(PATH)), Arg.lit(flags),
                       Arg.lit(0)], ret, 0, None)


def _open2(flags, ret):
    return (SYSCALLS["open"].nr, "open",
            lambda p: [Arg.var(p.new_str(PATH)), Arg.lit(flags)],
            ret, 0, None)


def _dup(fd, ret):
    return (SYSCALLS["dup"].nr, "dup", lambda p: [Arg.lit(fd)], ret, 0, None)


def _lseek(fd, off, ret):
    return (SYSCALLS["lseek"].nr, "lseek",
            lambda p: [Arg.lit(fd), Arg.lit(off), Arg.lit(0)], ret, 0, None)


def _pread(fd, off, ret, md5):
    return (SYSCALLS["pread64"].nr, "pread64",
            lambda p: [Arg.lit(fd),
                       Arg.var(p.new_var("b%d" % fd, 3, 4096, b"\0" * 4096)),
                       Arg.lit(4096), Arg.lit(off)], ret, 0, md5)


def _read(fd, ret, md5):
    return (SYSCALLS["read"].nr, "read",
            lambda p: [Arg.lit(fd),
                       Arg.var(p.new_var("r%d" % fd, 3, 4096, b"\0" * 4096)),
                       Arg.lit(4096)], ret, 0, md5)


def test_an_lseek_moves_the_cursor_so_the_two_reads_are_not_the_same_range():
    # The kernel moves the file position on an lseek. A buffered read after
    # `lseek(fd, 4096)` starts at 4096, so it is about different bytes than
    # an O_DIRECT pread at 0 -- and comparing the two would invent a
    # disagreement out of two unrelated ranges.
    r = _program_with_steps([
        _open(0, 3), _lseek(3, 4096, 4096), _read(3, 4096, _digest(0x11)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(3)], 0, 0, None),
        _open(O_DIRECT, 4), _pread(4, 0, 4096, _digest(0x22)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(4)], 0, 0, None),
    ])
    offs = [o[2] for o in read_observations(r)]
    assert offs == [4096, 0]
    assert ReadConsistencyOracle().check(r) == []


def test_a_write_moves_the_cursor_so_the_next_read_is_not_at_the_old_offset():
    r = _program_with_steps([
        _open(0, 3),
        (SYSCALLS["write"].nr, "write",
         lambda p: [Arg.lit(3), Arg.var(p.new_var("w", 3, 4096, b"\0" * 4096)),
                    Arg.lit(4096)], 100, 0, None),
        _read(3, 4096, _digest(0x11)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(3)], 0, 0, None),
        _open(O_DIRECT, 4), _pread(4, 100, 4096, _digest(0x22)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(4)], 0, 0, None),
    ])
    offs = [o[2] for o in read_observations(r)]
    assert offs == [100, 100]
    f = ReadConsistencyOracle().check(r)
    assert len(f) == 1 and "@100+256" in f[0]["detail"]


def test_open_with_o_direct_is_recognised_as_direct():
    # `open` takes its flags in the second argument, `openat` in the third.
    # A descriptor opened with `open` and O_DIRECT that is filed as buffered
    # puts both sides in the same bucket and the check never compares them.
    r = _program_with_steps([
        _open2(O_DIRECT, 3), _pread(3, 0, 4096, _digest(0x22)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(3)], 0, 0, None),
        _open(0, 4), _pread(4, 0, 4096, _digest(0x11)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(4)], 0, 0, None),
    ])
    assert [o[5] for o in read_observations(r)] == [True, False]
    assert len(ReadConsistencyOracle().check(r)) == 1


def test_a_duplicate_of_an_o_direct_descriptor_is_still_o_direct():
    # A duplicate shares the file description, so it shares the status
    # flags. Filing the duplicate as buffered puts both sides in the same
    # bucket and the check never compares them.
    r = _program_with_steps([
        _open(O_DIRECT, 3), _dup(3, 5), _pread(5, 0, 4096, _digest(0x22)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(5)], 0, 0, None),
        _open(0, 4), _pread(4, 0, 4096, _digest(0x11)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(4)], 0, 0, None),
    ])
    assert [o[5] for o in read_observations(r)] == [True, False]
    assert len(ReadConsistencyOracle().check(r)) == 1


def test_a_stale_observation_on_one_side_does_not_make_the_sides_disagree():
    # The buffered side saw the file twice: once before the file changed and
    # once after. The O_DIRECT read agrees with the second one. The sides
    # agree on an observation, so there is no disagreement to report.
    r = _program_with_steps([
        _open(0, 3),
        _pread(3, 0, 4096, _digest(0x11)),
        _pread(3, 0, 4096, _digest(0x22)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(3)], 0, 0, None),
        _open(O_DIRECT, 4), _pread(4, 0, 4096, _digest(0x22)),
        (SYSCALLS["close"].nr, "close", lambda p: [Arg.lit(4)], 0, 0, None),
    ])
    assert ReadConsistencyOracle().check(r) == []
