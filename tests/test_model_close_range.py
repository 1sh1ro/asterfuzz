"""close_range's bounds are unsigned 32-bit ints.

The handler compared them signed, so the "close everything" spelling --
close_range(0, ~0U), which a program writes as close_range(0, -1) -- drew
EINVAL from the model and 0 from the kernel. Every such call was reported
as a filesystem divergence with the model, not the guest, at fault.

The kernel truncates both bounds to 32 bits and compares them unsigned.
Measured on Linux 5.15:

    close_range(0, -1)                 -> 0
    close_range(0, 4294967295)         -> 0
    close_range(-1, -1)                -> 0
    close_range(5, 3)                  -> EINVAL
    close_range(4294967301, 4294967299) -> EINVAL   (truncates to 5, 3)
    close_range(4294967297, 4294967296) -> EINVAL   (truncates to 1, 0)
"""
from oracle import syscalls as S
from oracle.model import SysReplay, Tree, E_OK, E_INVAL
from oracle.program import Program, Arg, Syscall


def _close_range(first, last, flags=0):
    """One close_range call on an empty tree; returns the predicted errno."""
    p = Program()
    p.syscalls = [Syscall(S.NR["close_range"], "close_range",
                          [Arg.lit(first), Arg.lit(last), Arg.lit(flags)])]
    r = SysReplay(p)
    r.t = Tree()
    return r.replay().expects[0]


def test_the_close_everything_range_is_accepted():
    """close_range(0, ~0U) is the largest range, not an empty one."""
    assert _close_range(0, -1) == E_OK
    assert _close_range(0, 0xFFFFFFFF) == E_OK
    assert _close_range(-1, -1) == E_OK


def test_an_inverted_range_is_rejected():
    """first > last is still EINVAL -- the bounds are compared, not ignored."""
    assert _close_range(5, 3) == E_INVAL
    assert _close_range(10, 9) == E_INVAL


def test_the_bounds_are_truncated_to_32_bits_before_the_comparison():
    """The kernel truncates first and last, then compares them unsigned."""
    # 4294967301 truncates to 5, 4294967299 truncates to 3: 5 > 3.
    assert _close_range(4294967301, 4294967299) == E_INVAL
    # 4294967297 truncates to 1, 4294967296 truncates to 0: 1 > 0.
    assert _close_range(4294967297, 4294967296) == E_INVAL
    # 5 and 4294967295: 5 <= 0xFFFFFFFF, so the range is valid.
    assert _close_range(5, 0xFFFFFFFF) == E_OK


def test_the_flag_word_is_still_validated():
    """Only CLOSE_RANGE_UNSHARE and CLOSE_RANGE_CLOEXEC are known bits."""
    assert _close_range(0, 10, 0x2) == E_OK
    assert _close_range(0, 10, 0x4) == E_OK
    assert _close_range(0, 10, 0x8) == E_INVAL
    assert _close_range(0, 10, 0x10000) == E_INVAL
