"""Mutation must be aimed at the bytes the kernel parses.

Uniform havoc above the guard spends almost every flip in free blocks or file
data on a sparse fixture. These tests pin the driver-side metadata maps and
the containment of the operators: every changed byte must be inside a
reported metadata range, and the maps must include the structures a mount /
lookup / readdir reads while excluding file data.
"""
import importlib.util
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle import ext2fmt
from oracle.fs import base
from oracle.fs.exfat import format as exfat
from oracle.fs.ext2.metadata import metadata_ranges as ext2_ranges


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_priv = _load("_tpv", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "test_priv_invariant.py"))
_fs = _load("_tfs", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "test_fs_registry.py"))

BS = 4096


def _ext2():
    return _priv.make_image({"f": (0, b"x" * 100)})


def _covers(ranges, off):
    return any(a <= off < b for a, b in ranges)


def test_ext2_map_is_metadata_not_data():
    img = _ext2()
    ranges = ext2_ranges(img)
    L = ext2fmt.parse(img)
    assert ranges
    # Group 0's block bitmap, inode bitmap and inode table.
    for blk in (2, 3, 4):
        assert _covers(ranges, blk * BS), blk
    # The root directory block is metadata; the file's data block is not.
    root_blk = L.block_ptrs(2)[0]
    file_blk = L.block_ptrs(12)[0]
    assert root_blk == 8 and file_blk == 9
    assert _covers(ranges, root_blk * BS)
    assert not _covers(ranges, file_blk * BS)
    assert all(0 <= a < b <= len(img) for a, b in ranges)


def test_ext2_havoc_stays_inside_the_metadata_map():
    img = _ext2()
    ranges = ext2_ranges(img)
    rng = random.Random(11)
    for _ in range(20):
        data = bytearray(img)
        base.havoc(data, rng, 0, regions=ranges)
        for i, (old, new) in enumerate(zip(img, data)):
            if old != new:
                assert _covers(ranges, i), i


def test_ext2_splice_stays_inside_one_metadata_range():
    img = _ext2()
    ranges = ext2_ranges(img)
    donor = bytearray(img)
    for a, b in ranges:                    # differ everywhere metadata lives
        donor[a:b] = bytes(x ^ 0xFF for x in donor[a:b])
    rng = random.Random(3)
    data = bytearray(img)
    assert base.splice(data, bytes(donor), rng, BS, 0, regions=ranges)
    changed = [i for i, (a, b) in enumerate(zip(img, data)) if a != b]
    assert changed and all(_covers(ranges, i) for i in changed)


def test_exfat_map_covers_fat_and_root_but_not_file_clusters():
    img = bytes(_fs._sealed())
    ranges = exfat.metadata_ranges(img)
    L = exfat.parse(img)
    assert ranges
    assert _covers(ranges, L.fat_off * L.bps)
    assert _covers(ranges, L.cluster_off(L.root_cluster))
    # The fixture's single file lives in cluster 6; it is data, not metadata.
    assert not _covers(ranges, L.cluster_off(6))


def test_exfat_havoc_stays_inside_the_metadata_map():
    img = bytes(_fs._sealed())
    ranges = exfat.metadata_ranges(img)
    rng = random.Random(5)
    for _ in range(20):
        data = bytearray(img)
        base.havoc(data, rng, 0, regions=ranges)
        for i, (old, new) in enumerate(zip(img, data)):
            if old != new:
                assert _covers(ranges, i), i


def test_no_metadata_map_falls_back_to_the_whole_tail():
    rng = random.Random(1)
    data = bytearray(b"\0" * 65536)
    base.havoc(data, rng, 0x2000)
    assert any(data[0x2000:])
    assert not any(data[:0x2000])


def test_a_range_list_never_yields_a_span_outside_it():
    rng = random.Random(9)
    regions = [(0, 10), (1000, 2000)]
    for _ in range(200):
        a, b = base.pick_region(regions, rng)
        assert (a, b) in regions
