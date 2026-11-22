"""Filesystem profiles: one shared errno model, per-target capability data.

The point of `FsProfile` is that the 69 syscall handlers in `model.py` are
written once, and what varies per filesystem are a handful of declarative
facts. These tests pin those facts and, more importantly, that the model's
free functions consume a supplied profile rather than a hardcoded ext2
constant. Nothing here boots QEMU.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import model  # noqa: E402
from oracle.fsprofile import EXT2, EXFAT, RAMFS, PROFILES, profile_for  # noqa: E402


def test_default_and_unknown_names_resolve_to_ext2():
    """Every caller that predates profiles still gets ext2's rules."""
    assert profile_for("ext2") is EXT2
    assert profile_for("something-new") is EXT2
    assert set(PROFILES) == {"ext2", "exfat", "ramfs"}


def test_xattr_name_errno_uses_the_supplied_profile():
    """'user.x' stores on ext2; exFAT has no xattrs, so the fs answers EOPNOTSUPP.

    Before profiles this was one ext2 constant and exFAT would have predicted
    success where the kernel correctly rejects the call -- a manufactured
    finding on every xattr op.
    """
    assert model.xattr_name_errno("user.x", EXT2) == model.E_OK
    e = model.xattr_name_errno("user.x", EXFAT)
    assert e != model.E_OK, "a target with no xattr storage must reject"
    # an unknown namespace is a VFS rule, independent of the profile
    assert model.xattr_name_errno("bogus.x", EXT2) == model.E_OPNOTSUPP
    assert model.xattr_name_errno("bogus.x", EXFAT) == model.E_OPNOTSUPP


def test_xattr_value_cap_comes_from_the_profile():
    assert model.xattr_max_value("user", EXT2) == EXT2.xattr_value_max
    assert model.xattr_max_value("user", EXFAT) == 0


def test_capability_fields_are_per_target():
    """The three fields that used to be module constants now live per fs."""
    assert EXT2.direct_io_alignment == 4096
    assert EXFAT.direct_io_alignment is None
    assert RAMFS.direct_io_alignment is None
    assert EXT2.fallocate_modes == 0x03       # punch hole only
    assert EXFAT.fallocate_modes == 0         # no implementation
    assert EXFAT.has_symlinks is False        # exFAT has no symlink entries
    assert EXFAT.has_fifos is False
    assert EXT2.has_symlinks is True
