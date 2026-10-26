"""The L4 leak check fires on an allocated-but-never-freed block and stays
silent when it cannot judge the round.

The gate in oracle._leak_findings exists because a checker that reads only
the post image blames whatever it finds there on the kernel: a fixture whose
superblock tally and bitmaps already disagree was damaged before the guest
ever ran, and reporting that would be reporting the fuzzer's own poke. The
pre image must reconcile first. leak-bmp is never auto-emitted -- a round
that legitimately leaves files behind shrinks the bitmaps too -- so a
program that creates and keeps a file must not come back as a leak.
"""
import sys

import pytest

sys.path.insert(0, ".")

from oracle.oracle import _leak_findings  # noqa: E402


def test_no_images_no_claim():
    assert _leak_findings(None, None) == []
    assert _leak_findings(b"", None) == []


def _seed_image():
    """The real seed fixture, or skip: the gate is only worth testing on
    bytes the guest would actually mount."""
    from oracle import config
    p = config.SEED_IMAGE
    if not p.exists():
        pytest.skip("no seed image on this host")
    return p.read_bytes()


def _first_free_block_bit(img: bytes) -> tuple[int, int]:
    """(byte_offset, bit) of the first free block bit in group 0's bitmap."""
    from oracle import ext2fmt
    lay = ext2fmt.parse(img)
    bb = lay.groups[0]["bb"] * lay.bs
    for i in range(lay.blocks_per_group):
        if not (img[bb + (i >> 3)] >> (i & 7)) & 1:
            return bb + (i >> 3), i & 7
    raise AssertionError("no free block in group 0")


def test_leaked_block_is_caught():
    pre = _seed_image()
    off, bit = _first_free_block_bit(pre)
    post = bytearray(pre)
    post[off] |= 1 << bit          # allocated in the bitmap, tally untouched
    fs = _leak_findings(pre, bytes(post))
    assert len(fs) == 1
    f = fs[0]
    assert f["kind"] == "leak" and f["layer"] == "L4"
    assert f["dedup"].startswith("leak-sb:-1/")


def test_clean_round_reports_nothing():
    pre = _seed_image()
    assert _leak_findings(pre, pre) == []


def test_damaged_fixture_is_never_blamed_on_the_kernel():
    pre = _seed_image()
    off, _bit = _first_free_block_bit(pre)
    damaged = bytearray(pre)
    damaged[off] |= 1 << _bit      # the fixture itself is damaged pre-boot
    # The same damage in post: without the pre-reconcile guard this would
    # read as a kernel leak.
    assert _leak_findings(bytes(damaged), bytes(damaged)) == []
