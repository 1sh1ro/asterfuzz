"""The guest's fallocate check order, for a descriptor that was never opened.

The 64-mode table in `test_model_fallocate.py` was measured with a
descriptor that *was* open, so it says nothing about the order of the
checks that come before the descriptor is looked at.  This pins that
order, measured in the guest with eight programs whose descriptor was
never opened:

    fd 6, mode 0, offset  0, length 4096  -> EBADF
    fd 6, mode 0, offset -1, length 4096  -> EINVAL
    fd 6, mode 0, offset  0, length 0     -> EINVAL
    fd 6, mode 2, offset  0, length 4096  -> EBADF
    fd 6, mode 9, offset  0, length 4096  -> EBADF
    fd 6, mode 3, offset -1, length 4096  -> EINVAL
    fd 1, mode 0, offset -1, length 4096  -> EINVAL
    fd 1, mode 0, offset  0, length 0     -> EINVAL

Read down the first three: with a descriptor that was never opened, a
negative offset and a zero length are still EINVAL.  So the offset and the
length are checked *before* the descriptor.

Read the fourth and the fifth: with a good offset and length, the
descriptor is EBADF even for mode 2 and mode 9, which with a good
descriptor would be EOPNOTSUPP and EINVAL.  So the descriptor is checked
*before* the mode word.

The guest's order is therefore: the offset and the length, then the
descriptor, then the mode word, then the write access.

The model used to check the descriptor first, which made every fallocate
on a descriptor the program never opened answer EBADF -- and the guest
answers EINVAL whenever the offset or the length is also wrong.  That was
the finding `fallocate:9:22`: the model said EBADF, the guest said
EINVAL, and Linux said EBADF, so it looked like a kernel bug.
"""

import pytest

from oracle._fallocate_check import predict

NAMES = {0: "OK", 9: "EBADF", 22: "EINVAL", 95: "EOPNOTSUPP"}

# (descriptor, mode, offset, length, what the guest answered)
MEASURED = [
    (6, 0, 0, 4096, 9),
    (6, 0, -1, 4096, 22),
    (6, 0, 0, 0, 22),
    (6, 2, 0, 4096, 9),
    (6, 9, 0, 4096, 9),
    (6, 3, -1, 4096, 22),
    (1, 0, -1, 4096, 22),
    (1, 0, 0, 0, 22),
]


def _predict_with_fd(fd, mode, off, length):
    """The model's answer for a fallocate on a descriptor that is not open."""
    from oracle import program as P
    from oracle.model import SysReplay
    from oracle.model.image import Tree

    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, nlink=2)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o666, uid=1000, size=100)

    p = P.Program()
    r = SysReplay(p, t)
    # The descriptor the program names is not in the table: it was never
    # opened.  The model has to answer for the number, not for a variable.
    sc = _FakeSc([_lit(fd), _lit(mode), _lit(off), _lit(length)])
    return r.sc_fallocate(sc)


class _lit:
    def __init__(self, v):
        self.value = v & ((1 << 64) - 1)
        self.is_variable = False
        self.index = -1


class _FakeSc:
    def __init__(self, args):
        self.args = args
        self.name = "fallocate"
        self.ret_index = -1


@pytest.mark.parametrize("fd,mode,off,length,want", MEASURED,
                         ids=["fd%d_mode%d_off%d_len%d" % (f, m, o, l)
                              for f, m, o, l, _w in MEASURED])
def test_the_guests_check_order(fd, mode, off, length, want):
    got = _predict_with_fd(fd, mode, off, length)
    assert got == want, "fd=%d mode=%d offset=%d length=%d: model says %s, " \
        "the guest said %s" % (fd, mode, off, length,
                               NAMES.get(got, got), NAMES.get(want, want))


def test_the_offset_is_checked_before_the_descriptor():
    """The one that was wrong: a bad descriptor and a bad offset.

    The guest answers EINVAL -- the offset -- and the model used to
    answer EBADF -- the descriptor -- because the descriptor check came
    first.
    """
    assert _predict_with_fd(6, 0, -1, 4096) == 22
    assert _predict_with_fd(6, 0, 0, 4096) == 9


def test_the_descriptor_is_checked_before_the_mode_word():
    """With a good offset, the descriptor beats the mode word.

    Mode 2 is EOPNOTSUPP with an open descriptor and mode 9 is EINVAL;
    with a descriptor that was never opened both are EBADF.
    """
    assert _predict_with_fd(6, 2, 0, 4096) == 9
    assert _predict_with_fd(6, 9, 0, 4096) == 9


def test_the_offset_is_checked_before_the_mode_word():
    """And the offset beats the mode word too."""
    assert _predict_with_fd(6, 3, -1, 4096) == 22
    assert _predict_with_fd(6, 2, -1, 4096) == 22
