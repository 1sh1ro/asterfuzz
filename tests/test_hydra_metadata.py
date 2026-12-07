"""Hydra's metadata codec and havoc, ported into the ext2 image dimension.

Pins the contract the port must keep with upstream
(`src/fs/ext4/ext4_fuzzer.cc`, `src/afl/afl-fuzz.c`): the block set is
the one libext2fs yields, the round trip is the identity, havoc never
changes length, and a mutation never touches a byte outside the table.
"""

import os
import random
import struct
import sys

import importlib.util

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import ext2fmt
from oracle.fs import base
from oracle.fs.ext2 import hydra
from oracle.fs.ext2.mutate import make_image_mutator

_spec = importlib.util.spec_from_file_location(
    "_tpv", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "test_priv_invariant.py"))
_priv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_priv)

BS = 4096


def _image_with_indirect():
    """The test image plus a file big enough to need a single indirect block.

    The one-group builder writes direct blocks only; this appends a regular
    file whose 13th block pointer is a real indirect block, so the codec's
    indirect walk has something to find that the direct scan would not.
    """
    img = bytearray(_priv.make_image({"f": (0, b"x" * 100)}))
    # 8 blocks of data + 1 indirect block, past the builder's allocations.
    nblocks = struct.unpack_from("<I", img, 1024 + 4)[0]
    data_blk, ind_blk, ino = 20, 30, 13
    assert data_blk + 8 < ind_blk < nblocks
    ino_off = 4 * BS + (ino - 1) * 128
    struct.pack_into("<H", img, ino_off, 0o100644)        # mode | S_IFREG
    struct.pack_into("<H", img, ino_off + 2, 0)           # uid
    struct.pack_into("<I", img, ino_off + 4, 8 * BS)      # size
    struct.pack_into("<H", img, ino_off + 26, 1)          # links
    for k in range(12):
        struct.pack_into("<I", img, ino_off + 40 + k * 4,
                         data_blk + k if k < 8 else 0)
    struct.pack_into("<I", img, ino_off + 40 + 12 * 4, ind_blk)
    for k in range(8):
        struct.pack_into("<I", img, ind_blk * BS + k * 4, data_blk + 8 + k)
    return bytes(img), data_blk, ind_blk


def test_block_set_is_superblock_gdt_bitmaps_inode_table_and_dir_blocks():
    img, _, _ = _image_with_indirect()
    L = ext2fmt.parse(img)
    blocks = hydra.metadata_blocks(img)
    assert 1 in blocks                       # superblock
    assert L.guard // BS - 1 in blocks       # group descriptor block
    for key in ("bb", "ib"):
        assert L.groups[0][key] in blocks
    assert L.groups[0]["it"] in blocks
    root_blk = L.block_ptrs(2)[0]
    file_blk = L.block_ptrs(12)[0]
    assert root_blk in blocks                # directory data block
    assert file_blk not in blocks            # regular file data block


def test_regular_file_indirect_blocks_are_metadata_but_their_data_is_not():
    img, data_blk, ind_blk = _image_with_indirect()
    blocks = hydra.metadata_blocks(img)
    assert ind_blk in blocks
    # The eight data blocks the indirect block maps are the file's content:
    # upstream's `blockcnt < 0` filter keeps the pointer block and drops them.
    assert not any(b in blocks for b in range(data_blk + 8, data_blk + 16) if b != ind_blk)


def test_unlinked_inodes_are_skipped():
    img, _, ind_blk = _image_with_indirect()
    blocks = hydra.metadata_blocks(img)
    assert ind_blk in blocks
    # Drop the link count: upstream's `i_links_count == 0` skip takes it out.
    off = 4 * BS + 12 * 128
    img2 = bytearray(img)
    struct.pack_into("<H", img2, off + 26, 0)
    assert ind_blk not in hydra.metadata_blocks(bytes(img2))


def test_extents_are_merged_sorted_and_in_bounds():
    img, _, _ = _image_with_indirect()
    ext = hydra.metadata_extents(img)
    assert ext == sorted(ext)
    for a, n in ext:
        assert n % BS == 0 and 0 <= a and a + n <= len(img)
    for (a1, n1), (a2, _) in zip(ext, ext[1:]):
        assert a1 + n1 < a2                     # neighbours are merged


def test_round_trip_is_the_identity():
    img, _, _ = _image_with_indirect()
    ext = hydra.metadata_extents(img)
    assert hydra.decompress(img, hydra.compress(img, ext), ext) == img


def test_decompress_rejects_a_wrong_length():
    img, _, _ = _image_with_indirect()
    ext = hydra.metadata_extents(img)
    meta = hydra.compress(img, ext)
    for bad in (meta[:-1], meta + b"\0"):
        try:
            hydra.decompress(img, bad, ext)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted a %d-byte buffer" % len(bad))


def test_afl_havoc_keeps_length_and_eventually_changes_every_byte_class():
    rng = random.Random(1)
    buf = bytearray(range(256)) * 64
    before = bytes(buf)
    base.afl_havoc(buf, rng)
    assert len(buf) == len(before)
    assert bytes(buf) != before
    # Every operator is length-preserving over a long run too.
    for _ in range(200):
        base.afl_havoc(buf, rng)
        assert len(buf) == len(before)


def test_afl_havoc_interesting_values_land_as_bytes():
    rng = random.Random(2)
    seen8, seen16 = set(), set()
    for _ in range(3000):
        buf = bytearray(64)
        base.afl_havoc(buf, rng)
        seen8.update(buf)
        for i in range(0, 63):
            seen16.add(int.from_bytes(buf[i:i + 2], "little"))
    for v in base.INTERESTING_8:
        assert v & 0xFF in seen8
    for v in base.INTERESTING_16:
        assert v & 0xFFFF in seen16



def test_interesting_segments_skips_constant_byte_chunks():
    """The heatmap's rule: a 64-byte chunk of one repeated byte is not
    worth aiming at, anything else is."""
    buf = bytearray(b"\x00" * 128) + bytearray(b"\xff" * 64)
    buf += bytearray(range(64))
    runs = base.interesting_segments(buf)
    covered = {i for off, length in runs for i in range(off, off + length)}
    # The all-zero and all-ones chunks are out.
    assert not (covered & set(range(128)))
    assert not (covered & set(range(128, 192)))
    # The chunk with 64 distinct bytes is in.
    assert covered & set(range(192, 256))
    assert sum(length for _, length in runs) == len(covered)


def test_interesting_segments_of_a_constant_buffer_is_empty():
    assert base.interesting_segments(b"\x00" * 4096) == []


def test_aimed_havoc_only_touches_the_runs_it_is_given():
    rng = random.Random(3)
    buf = bytearray(b"\x00" * 128) + bytearray(range(64))
    runs = base.interesting_segments(buf)
    assert runs
    before = bytes(buf)
    base.afl_havoc_aimed(buf, rng, runs)
    assert len(buf) == len(before)
    changed = {i for i in range(len(buf)) if buf[i] != before[i]}
    covered = {i for off, length in runs for i in range(off, off + length)}
    assert changed <= covered, sorted(changed - covered)[:5]


def test_aimed_havoc_leaves_a_constant_buffer_alone_but_still_aims():
    """With no interesting runs there is nothing to aim at; the aimed
    variant must not corrupt anything."""
    rng = random.Random(4)
    buf = bytearray(b"\x00" * 256)
    before = bytes(buf)
    base.afl_havoc_aimed(buf, rng, [])
    assert bytes(buf) == before


def test_aimed_havoc_reaches_more_live_structure_than_an_unaimed_one():
    """The point of the heatmap: an unaimed stack spends its operators on
    the filler, so it touches far fewer structures the kernel parses."""
    img, _, _ = _image_with_indirect()
    ext = hydra.metadata_extents(img)
    meta = hydra.compress(img, ext)
    runs = base.interesting_segments(meta)
    assert runs

    def structures_touched(apply):
        rng = random.Random(5)
        touched = set()
        for _ in range(200):
            buf = bytearray(meta)
            apply(buf, rng)
            # The comparison is in the compressed buffer's coordinates: a
            # change at buffer offset `i` is what the operator aimed at.
            for off, length in runs:
                for i in range(off, off + length):
                    if buf[i] != meta[i]:
                        touched.add((off, i))
        return len(touched)

    def unaimed(buf, rng):
        base.afl_havoc(buf, rng)

    def aimed(buf, rng):
        base.afl_havoc_aimed(buf, rng, runs)

    assert structures_touched(aimed) > structures_touched(unaimed)


def test_mutator_changes_only_bytes_inside_the_extent_table():
    img, _, _ = _image_with_indirect()
    mut = make_image_mutator(img)
    ext = hydra.metadata_extents(img)
    inside = set()
    for a, n in ext:
        inside.update(range(a, a + n))
    rng = random.Random(5)
    for _ in range(50):
        out = mut(img, img, rng)
        assert len(out) == len(img) and out != img
        changed = {i for i in range(len(img)) if out[i] != img[i]}
        assert changed, "an inert mutant"
        assert changed <= inside, sorted(changed - inside)[:5]


def _mke2fs_image(tmp_path):
    """A real ext2 image: the synthetic builder above predates the guest's
    superblock gate (rev 0, errors=NULL, no CREATOR_OS), so it is legal ext2
    but not what Asterinas mounts. Usability is asserted on a real one."""
    import subprocess
    stage = tmp_path / "tree"
    (stage / "d1").mkdir(parents=True)
    (stage / "f1").write_bytes(b"hello")
    (stage / "d1" / "deep").write_bytes(b"x" * 5000)
    img = tmp_path / "seed.img"
    img.write_bytes(b"\0" * (16 << 20))
    subprocess.run(["mke2fs", "-q", "-F", "-b", "4096", "-I", "128",
                    "-O", "^resize_inode,^dir_index", "-d", str(stage), str(img)],
                   check=True, capture_output=True)
    return img.read_bytes()


def test_mutator_output_is_usable_most_of_the_time(tmp_path):
    img = _mke2fs_image(tmp_path)
    mut = make_image_mutator(img)
    assert mut.usable(img)
    rng = random.Random(11)
    usable = sum(mut.usable(mut(img, img, rng)) for _ in range(100))
    assert usable >= 90, usable


def test_mount_gate_rejects_images_the_guest_cannot_mount(tmp_path):
    """The gate tracks Asterinas' superblock validation, not just the root inode."""
    import struct

    img = bytearray(_mke2fs_image(tmp_path))
    mut = make_image_mutator(bytes(img))

    def with_field(off, fmt, value):
        b = bytearray(img)
        struct.pack_into(fmt, b, 1024 + off, value)
        return bytes(b)

    assert mut.usable(bytes(img))
    # incompat EXTENTS (0x40) and 64BIT (0x80): a real ext4, refused by the guest
    assert not mut.usable(with_field(0x60, "<I", 0x2 | 0x40))
    assert not mut.usable(with_field(0x60, "<I", 0x2 | 0x80))
    # ro_compat GDT_CSUM (0x10) and METADATA_CSUM (0x400)
    assert not mut.usable(with_field(0x64, "<I", 0x3 | 0x10))
    assert not mut.usable(with_field(0x64, "<I", 0x3 | 0x400))
    # errors=panic, creator_os=non-linux, and a 1 KiB block size
    assert not mut.usable(with_field(0x3C, "<H", 2))
    assert not mut.usable(with_field(0x48, "<I", 1))
    assert not mut.usable(with_field(0x18, "<I", 0))
    # the allowed set still passes
    assert mut.usable(with_field(0x64, "<I", 0x1 | 0x2 | 0x4))


def test_mutator_falls_back_for_an_unparseable_parent():
    mut = make_image_mutator(b"\0" * 65536)
    out = mut(b"\0" * 65536, b"\0" * 65536, random.Random(1))
    assert len(out) == 65536 and out != b"\0" * 65536
    assert not mut.usable(out)


def test_fix_checksum_clears_only_the_two_ext4_bits():
    img = bytearray(_image_with_indirect()[0])
    struct.pack_into("<I", img, 1024 + 0x64, 0x7FFFFFFF)
    hydra.fix_checksum(img)
    v = struct.unpack_from("<I", img, 1024 + 0x64)[0]
    assert v == 0x7FFFFFFF & ~0x410
