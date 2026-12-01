"""`--fs` selects a driver, and ext2 stays the default and the old code path.

The exFAT half is checked against a boot region taken verbatim from a real
volume written by `newfs_exfat`, compressed into `REAL_BOOT_REGION` below: the
checksum it must yield (0x4127441f) is that volume's, not one our own writer
produced. A reader/writer pair that agrees with itself is exactly the test
that would have blessed the per-sector checksum this module replaced.
"""
import base64
import os
import struct
import sys
import zlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import config, fs as fs_mod                    # noqa: E402
from oracle.fs.exfat import format as exfat                # noqa: E402
from oracle.fs.exfat import poke as exfat_poke             # noqa: E402

# First 11 sectors (the checksummed boot region) of a real exFAT volume.
REAL_BOOT_REGION = base64.b64decode(
    "eNp7XTbBNcLNMURBQYGBIuAAoRqgmIGRgeEBOwMDK5ApKf0lC8TnZGZsYIQq/zIKBgEI"
    "XcUwCkYwGI3/0fgfBaPxPwpG438UjMb/KBiN/1EwGv+jYDT+R8EoGAXDHQAAB5WE1g==")
REAL_CHECKSUM = 0x4127441F

FAT_OFF = 128 * 512      # the volume's geometry, from the boot region
HEAP_OFF = 256 * 512
ROOT_CLUSTER = 5


def _volume(entries=True) -> bytearray:
    """A complete 8 MiB volume: the real boot region, a FAT, one root entry."""
    img = bytearray(8 * 1024 * 1024)
    img[:len(zlib.decompress(REAL_BOOT_REGION))] = zlib.decompress(REAL_BOOT_REGION)
    struct.pack_into("<I", img, FAT_OFF + ROOT_CLUSTER * 4, 0xFFFFFFFF)
    if not entries:
        return img
    off = HEAP_OFF + (ROOT_CLUSTER - 2) * 4096
    # File entry: type 0x85, two secondaries, attribute 0x20 (archive).
    img[off:off + 32] = bytes([0x85, 2, 0, 0]) + struct.pack("<H", 0x20) + bytes(26)
    # Stream extension: NoFatChain, name length 5, first cluster 6, size 5.
    st = bytearray(32)
    st[0], st[1], st[3] = 0xC0, 0x03, 5
    struct.pack_into("<Q", st, 8, 5)
    struct.pack_into("<I", st, 20, 6)
    struct.pack_into("<Q", st, 24, 5)
    img[off + 32:off + 64] = st
    # File name entry, "hello".
    name = bytearray(32)
    name[0] = 0xC1
    name[2:2 + 10] = "hello".encode("utf-16le")
    img[off + 64:off + 96] = name
    return img


def _sealed(entries=True) -> bytearray:
    """A volume whose checksum sector is the real volume's."""
    img = _volume(entries)
    exfat_poke.repair_boot_region(img, 512)
    return img


def test_boot_checksum_matches_a_real_volume():
    """One checksum over sectors 0..10, not one per sector."""
    region = zlib.decompress(REAL_BOOT_REGION)
    assert len(region) == 11 * 512
    assert exfat.boot_checksum(region, 512) == REAL_CHECKSUM


def test_repair_writes_the_checksum_sector_and_the_backup():
    img = _sealed()
    want = exfat.boot_checksum(bytes(img), 512)
    assert struct.unpack_from("<I", img, 11 * 512)[0] == want
    assert struct.unpack_from("<I", img, 23 * 512)[0] == want
    # The backup boot region is a copy of sectors 0..11.
    assert bytes(img[12 * 512:24 * 512]) == bytes(img[:12 * 512])


def test_checksum_sector_is_not_itself_checksummed():
    img = _sealed()
    before = exfat.boot_checksum(bytes(img), 512)
    img[11 * 512] ^= 0xFF                     # only the stored value changes
    assert exfat.boot_checksum(bytes(img), 512) == before
    assert not exfat.checksum_ok(bytes(img), exfat.parse(bytes(img)))


def test_walk_reads_a_spec_shaped_directory():
    img = _sealed()
    nodes = exfat.walk(bytes(img))
    assert nodes[""]["type"] == "dir"
    assert nodes["hello"] == {"type": "file", "size": 5}


def test_walk_follows_a_directory_chain():
    img = _sealed()
    layout = exfat.parse(bytes(img))
    # Turn the root entry into a directory: cluster 6, contiguous (NoFatChain).
    root_off = layout.cluster_off(ROOT_CLUSTER)
    st = bytearray(img[root_off + 32:root_off + 64])
    st[1] = 0x03                              # AllocationPossible | NoFatChain
    struct.pack_into("<I", st, 20, 6)
    struct.pack_into("<Q", st, 24, layout.cluster_bytes)
    root_off = layout.cluster_off(ROOT_CLUSTER)
    img[root_off + 32:root_off + 64] = st
    f = bytearray(img[root_off:root_off + 32])
    f[4:6] = struct.pack("<H", 0x10)          # directory attribute
    img[root_off:root_off + 32] = f
    # One file entry inside cluster 6.
    off = layout.cluster_off(6)
    img[off:off + 32] = bytes([0x85, 2, 0, 0]) + struct.pack("<H", 0x20) + bytes(26)
    st2 = bytearray(32)
    st2[0], st2[1], st2[3] = 0xC0, 0x03, 6
    struct.pack_into("<I", st2, 20, 7)
    struct.pack_into("<Q", st2, 24, 1)
    img[off + 32:off + 64] = st2
    nm = bytearray(32)
    nm[0] = 0xC1
    nm[2:2 + 12] = "inside".encode("utf-16le")
    img[off + 64:off + 96] = nm
    nodes = exfat.walk(bytes(img))
    assert nodes["hello"]["type"] == "dir"
    assert nodes["hello/inside"] == {"type": "file", "size": 1}


def test_mutator_preserves_length_and_always_changes_bytes():
    """A candidate may be unmountable -- the gate exists to reject those --
    but it must never change the image length (virtio-blk needs a fixed
    geometry) and must never be the input unchanged."""
    img = bytes(_sealed())
    mut = fs_mod.get("exfat").make_image_mutator(img)
    import random
    rng = random.Random(7)
    usable = 0
    for _ in range(24):
        out = mut(img, img, rng)
        assert len(out) == len(img)
        assert out != img
        usable += mut.usable(out)
    assert usable, "the gate must accept some candidates"
    assert mut.usable(img)


def test_a_broken_boot_region_is_not_usable():
    img = _sealed()
    assert fs_mod.get("exfat").make_image_mutator(img).usable(bytes(img))
    img[exfat.BOOT_SIG_OFF] ^= 0xFF
    assert exfat.parse(bytes(img)) is None
    assert not fs_mod.get("exfat").make_image_mutator(img).usable(bytes(img))
    assert not fs_mod.get("exfat").make_image_mutator(img).usable(b"\0" * 65536)


def test_structural_pokes_keep_the_volume_readable():
    """Pokes that do not break the boot region must survive the checksum."""
    img = _sealed()
    targets = exfat_poke.live_targets(bytes(img))
    for name in ("fat-chain", "checksum-only"):
        damaged = bytearray(img)
        exfat_poke.POKES[name](damaged, targets)
        exfat_poke.repair_boot_region(damaged, 512)
        layout = exfat.parse(bytes(damaged))
        assert layout is not None, name
        assert exfat.checksum_ok(bytes(damaged), layout), name


def test_the_live_pokes_aim_at_what_the_volume_actually_uses():
    """The live-structure pokes hit real structures and keep entry checksums."""
    img = bytes(_sealed())
    targets = exfat_poke.live_targets(img)
    assert targets["root"] == ROOT_CLUSTER
    assert targets["clusters"], "the fixture has a live directory cluster"
    assert targets["entries"], "the fixture has a live file entry set"

    import struct as _struct

    # fat-chain now prefers the root: mount must count that chain, so this
    # is a deterministic hang rather than a draw that may miss the kernel.
    d = bytearray(img)
    exfat_poke.POKES["fat-chain"](d, targets)
    L = exfat.parse(bytes(d))
    assert L.fat(targets["root"]) == targets["root"]
    assert list(L.chain(targets["root"])) == [targets["root"]]

    for name in ("file-cluster-one", "data-length-mismatch"):
        d = bytearray(img)
        exfat_poke.POKES[name](d, targets)
        layout = exfat.parse(bytes(d))
        for clusters, stream_slot in targets["entries"]:
            primary_slot = stream_slot - 1
            primary_off = layout.cluster_off(clusters[0]) + primary_slot * 32
            secondary = d[primary_off + 1]
            checksum = 0
            for slot in range(primary_slot, primary_slot + secondary + 1):
                off = layout.cluster_off(clusters[0]) + slot * 32
                for pos, value in enumerate(d[off:off + 32]):
                    if slot == primary_slot and pos in (2, 3):
                        continue
                    checksum = ((checksum << 15) | (checksum >> 1)) & 0xFFFF
                    checksum = (checksum + value) & 0xFFFF
            assert _struct.unpack_from("<H", d, primary_off + 2)[0] == checksum

    d = bytearray(img)
    exfat_poke.POKES["file-cluster-one"](d, targets)
    clusters, stream_slot = targets["entries"][0]
    layout = exfat.parse(bytes(d))
    off = layout.cluster_off(clusters[0]) + stream_slot * 32
    assert _struct.unpack_from("<I", d, off + 20)[0] == 1

    d = bytearray(img)
    exfat_poke.POKES["data-length-mismatch"](d, targets)
    off = layout.cluster_off(clusters[0]) + stream_slot * 32
    assert _struct.unpack_from("<Q", d, off + exfat_poke.ST_VALID_LEN_OFF)[0] \
        == 5 + layout.cluster_bytes
    assert _struct.unpack_from("<Q", d, off + exfat_poke.ST_DATA_LEN_OFF)[0] == 5


def test_first_cluster_zero_aims_at_a_directory_and_repairs_its_checksum():
    img = _sealed()
    layout = exfat.parse(bytes(img))
    root_off = layout.cluster_off(ROOT_CLUSTER)
    primary = bytearray(img[root_off:root_off + 32])
    primary[4:6] = struct.pack("<H", 0x10)
    img[root_off:root_off + 32] = primary
    stream = bytearray(img[root_off + 32:root_off + 64])
    struct.pack_into("<I", stream, 20, 6)
    struct.pack_into("<Q", stream, 24, layout.cluster_bytes)
    img[root_off + 32:root_off + 64] = stream

    targets = exfat_poke.live_targets(bytes(img))
    assert targets["directories"]
    d = bytearray(img)
    exfat_poke.POKES["first-cluster-zero"](d, targets)
    clusters, stream_slot = targets["directories"][0]
    layout = exfat.parse(bytes(d))
    off = layout.cluster_off(clusters[0]) + stream_slot * 32
    assert struct.unpack_from("<I", d, off + 20)[0] == 0
    primary_off = layout.cluster_off(clusters[0]) + (stream_slot - 1) * 32
    secondary = d[primary_off + 1]
    checksum = 0
    for slot in range(stream_slot - 1, stream_slot + secondary):
        entry_off = layout.cluster_off(clusters[0]) + slot * 32
        for pos, value in enumerate(d[entry_off:entry_off + 32]):
            if slot == stream_slot - 1 and pos in (2, 3):
                continue
            checksum = ((checksum << 15) | (checksum >> 1)) & 0xFFFF
            checksum = (checksum + value) & 0xFFFF
    assert struct.unpack_from("<H", d, primary_off + 2)[0] == checksum


def test_the_live_poke_candidates_survive_the_mount_gate():
    """A live poke must still parse, checksum, and expose a readable root."""
    img = bytes(_sealed())
    mut = fs_mod.get("exfat").make_image_mutator(img)
    targets = exfat_poke.live_targets(img)
    for name in sorted(exfat_poke.LIVE_POKES):
        d = bytearray(img)
        exfat_poke.POKES[name](d, targets)
        exfat_poke.repair_boot_region(d, 512)
        assert mut.usable(bytes(d)), name
    assert fs_mod.get("ext2").MODEL is True
    assert fs_mod.get("exfat").MODEL is False
    with pytest.raises(SystemExit) as exc:
        fs_mod.get("ntfs")
    assert "ext2" in str(exc.value)


def test_detect_uses_each_format_magic():
    assert fs_mod.detect(bytes(_sealed())) == "exfat"
    ext2 = bytearray(8192)
    struct.pack_into("<H", ext2, 1024 + 0x38, 0xEF53)
    assert fs_mod.detect(bytes(ext2)) == "ext2"
    assert fs_mod.detect(b"\0" * 8192) is None


def test_use_fs_keeps_ext2_flat_and_isolates_others(tmp_path):
    try:
        config.use_fs("exfat", tmp_path)
        assert config.SEED_IMAGE == tmp_path / "fs/exfat/seed_exfat.img"
        assert config.TARGET_IMAGE == tmp_path / "fs/exfat/disk.img"
        assert config.ISO == tmp_path / "fs/exfat/asterfuzz.iso"
        config.use_fs("ext2", tmp_path)
        assert config.SEED_IMAGE == tmp_path / "seed_ext2.img"
        assert config.TARGET_IMAGE == tmp_path / "disk.img"
        assert config.ISO == tmp_path / "asterfuzz.iso"
    finally:
        config.use_fs("ext2")


def test_ext2_driver_still_routes_to_the_old_parsers():
    drv = fs_mod.get("ext2")
    assert drv.MOUNT_TYPE == "ext2"
    assert drv.image_kinds(b"\0" * 8192) == {}
    mut = drv.make_image_mutator(b"\0" * 8192)
    assert not mut.usable(b"\0" * 8192)
