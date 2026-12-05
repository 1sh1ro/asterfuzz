"""`--fs` selects a driver; ext2 is the only one the Python side carries.

The registry used to hold exFAT too, checked against a boot region taken
verbatim from a real `newfs_exfat` volume. That half moved to the Rust
engine (`engine/src/exfat.rs`) with the same real-volume checksum vector,
and the Python driver was deleted; these tests now pin what is left: ext2
routes to the old parsers, `detect` reads the ext2 magic, and `use_fs`
keeps the flat layout the existing boxes depend on.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import config, fs as fs_mod                    # noqa: E402


def test_detect_reads_the_ext2_magic():
    ext2 = bytearray(8192)
    struct.pack_into("<H", ext2, 1024 + 0x38, 0xEF53)
    assert fs_mod.detect(bytes(ext2)) == "ext2"
    assert fs_mod.detect(b"\0" * 8192) is None


def test_use_fs_keeps_ext2_flat(tmp_path):
    try:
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


def test_exfat_is_a_model_profile_not_a_runnable_driver():
    """exFAT's profile exists so the model can judge its rounds; its reader,
    seed builder and mutator are the engine's. A runner that listed it would
    die on `.make_seed`."""
    assert "exfat" in fs_mod.names()
    assert "exfat" not in fs_mod.runnable()
    assert fs_mod.get("exfat").MODEL is True
    assert not hasattr(fs_mod.get("exfat"), "make_seed")
    assert fs_mod.DEFAULT == "ext2"
