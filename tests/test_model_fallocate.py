"""The measured fallocate matrix as a regression test.

Every expected value here was measured on the control kernel (Linux 5.15)
against the seed image loop-mounted as ext2 -- see oracle/_fallocate_check.py
for the probe provenance.  If a model edit makes any of these red, the edit
is wrong: the table is the kernel's behaviour, not our preference.
"""
import pytest

from oracle._fallocate_check import MEASURED, predict

NAMES = {9: "EBADF", 22: "EINVAL", 95: "EOPNOTSUPP", 0: "OK"}


def test_matrix_size():
    # 64 modes x both descriptor kinds -- a dropped row must be loud.
    assert len(MEASURED) == 64
    # Values are only ever OK / EBADF / EINVAL / EOPNOTSUPP (0/9/22/95);
    # anything else means the transcription drifted off the probe.
    assert set(v for pair in MEASURED.values() for v in pair) <= {0, 9, 22, 95}


@pytest.mark.parametrize("mode", sorted(MEASURED))
@pytest.mark.parametrize("flags", [0, 2], ids=["O_RDONLY", "O_RDWR"])
def test_fallocate_measured_matrix(mode, flags):
    want = MEASURED[mode][1 if flags == 2 else 0]
    got = predict(flags, mode)
    assert got == want, "mode=%d flags=%d: model says %s, kernel said %s" % (
        mode, flags, NAMES.get(got, got), NAMES.get(want, want))
