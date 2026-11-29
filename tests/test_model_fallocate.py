"""The measured fallocate matrix as a regression test.

There are two tables, and they are not the same.

`oracle/_fallocate_check.py` holds the table measured on the control kernel
(Linux 5.15) against the seed image loop-mounted as ext2.  The model used
to follow that table.

The table the model follows now is the *guest's*: 128 programs, one per
mode and per descriptor kind, run against Asterinas itself and read back
from the executor's trace.  Asterinas' ext2 and Linux's ext2 answer three
of the sixty-four modes differently, and the differences are exactly the
ones a campaign runs into:

    mode 0  (the plain allocate)   the guest says OK,
                                    Linux's ext2 says EOPNOTSUPP
    mode 1  (KEEP_SIZE alone)       the guest says OK,
                                    Linux's ext2 says EOPNOTSUPP
    mode 3  (PUNCH_HOLE|KEEP_SIZE)  the guest says EOPNOTSUPP,
                                    Linux's ext2 says OK

The guest implements the plain allocate and does not implement the punch
hole; Linux's ext2 is the other way round.  The model predicts the guest,
so the guest's table is the one pinned here -- and the Linux table stays
pinned too, as the record of what the other filesystem does.

If a model edit makes any of these red, the edit is wrong: the table is
the guest's behaviour, not our preference.
"""
import pytest

from oracle._fallocate_check import MEASURED as LINUX_MEASURED
from oracle._fallocate_check import predict

NAMES = {9: "EBADF", 22: "EINVAL", 95: "EOPNOTSUPP", 0: "OK"}

# The guest's own table, measured in the guest.  {mode: (O_RDONLY, O_RDWR)}.
#
# The order the guest checks in is visible in the read-only column, and it
# is not the same as the order the model used to assume.  A read-only
# descriptor with a mode the guest's ext2 supports -- mode 0, the plain
# allocate -- is EBADF, because the descriptor is not open for writing.
# A read-only descriptor with a mode the guest's ext2 does *not* support --
# mode 2, the bare punch hole -- is EOPNOTSUPP, because the mode word is
# refused before the descriptor is looked at.
#
# So the mode's own rules come first, then the descriptor's write access,
# then the filesystem's support for the mode.  The read-only column is what
# pins that order down: it disagrees with the write-access column on
# exactly the modes the filesystem supports, and on no others.
GUEST = {
    0: (9, 0), 1: (9, 0), 2: (95, 95), 3: (9, 95),
    4: (95, 95), 5: (95, 95), 6: (95, 95), 7: (95, 95),
    8: (9, 95), 9: (22, 22), 10: (95, 95), 11: (22, 22),
    12: (95, 95), 13: (95, 95), 14: (95, 95), 15: (95, 95),
    16: (9, 95), 17: (9, 95), 18: (95, 95), 19: (95, 95),
    20: (95, 95), 21: (95, 95), 22: (95, 95), 23: (95, 95),
    24: (22, 22), 25: (22, 22), 26: (95, 95), 27: (95, 95),
    28: (95, 95), 29: (95, 95), 30: (95, 95), 31: (95, 95),
    32: (9, 95), 33: (22, 22), 34: (95, 95), 35: (22, 22),
    36: (95, 95), 37: (95, 95), 38: (95, 95), 39: (95, 95),
    40: (22, 22), 41: (22, 22), 42: (95, 95), 43: (22, 22),
    44: (95, 95), 45: (95, 95), 46: (95, 95), 47: (95, 95),
    48: (22, 22), 49: (22, 22), 50: (95, 95), 51: (95, 95),
    52: (95, 95), 53: (95, 95), 54: (95, 95), 55: (95, 95),
    56: (22, 22), 57: (22, 22), 58: (95, 95), 59: (95, 95),
    60: (95, 95), 61: (95, 95), 62: (95, 95), 63: (95, 95),
}


def test_matrix_size():
    # 64 modes x both descriptor kinds -- a dropped row must be loud.
    assert len(MEASURED := GUEST) == 64
    assert len(LINUX_MEASURED) == 64
    # Values are only ever OK / EBADF / EINVAL / EOPNOTSUPP (0/9/22/95);
    # anything else means the transcription drifted off the probe.
    assert set(v for pair in GUEST.values() for v in pair) <= {0, 9, 22, 95}
    assert set(v for pair in LINUX_MEASURED.values()
               for v in pair) <= {0, 9, 22, 95}


@pytest.mark.parametrize("mode", sorted(GUEST))
@pytest.mark.parametrize("flags", [0, 2], ids=["O_RDONLY", "O_RDWR"])
def test_fallocate_measured_matrix(mode, flags):
    want = GUEST[mode][1 if flags == 2 else 0]
    got = predict(flags, mode)
    assert got == want, "mode=%d flags=%d: model says %s, guest said %s" % (
        mode, flags, NAMES.get(got, got), NAMES.get(want, want))


def test_the_guest_and_linux_differ_on_exactly_three_modes():
    """The two ext2s are not the same filesystem.

    This is the reason the model follows the guest's table rather than
    Linux's: three of the sixty-four modes answer differently, and a
    campaign that compared the model against Linux would have reported the
    other sixty-one correctly and these three backwards.
    """
    diff = [m for m in sorted(GUEST)
            if GUEST[m][1] != LINUX_MEASURED[m][1]]
    assert diff == [0, 1, 3]
