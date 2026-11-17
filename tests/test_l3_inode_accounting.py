"""The inode-accounting check: a listed name must have an inode behind it.

A remount can leave a dirent whose inode was never written. `ls` still prints
the entry, so every comparison of sizes and types reports the round clean; only
a lookup of the inode can see that the name resolves to nothing.
"""
import importlib.util
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle.checks.l3_inode_accounting import (                 # noqa: E402
    InodeAccountingOracle, orphaned_names)
from oracle.imageread import Reader                             # noqa: E402


_spec = importlib.util.spec_from_file_location(
    "_tpv2", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "test_priv_invariant.py"))
_tpv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tpv)


class _Round:
    """The only attributes this oracle reads."""

    def __init__(self, ls, image, pre_ls=None, post_image=None):
        self.real_ls = ls
        self.pre_ls = pre_ls if pre_ls is not None else dict(ls)
        self.base_image = image
        self.post_image = post_image if post_image is not None else image
        self.hung = False
        self.crashed = False
        self._fixture = None

    @property
    def fixture(self):
        if self._fixture is None and self.base_image is not None:
            self._fixture = Reader(self.base_image)
        return self._fixture


def _img(files=None):
    return _tpv.make_image(files or {"a": (1000, b"content-a")})


def test_a_real_path_is_silent():
    o = InodeAccountingOracle()
    r = _Round({"/a": {"type": "file", "size": 9}}, _img())
    assert o.applies(r)
    assert o.check(r) == []


def test_a_listed_name_with_no_inode_is_reported():
    o = InodeAccountingOracle()
    r = _Round({"/a": {"type": "file", "size": 9},
                "/ghost": {"type": "file", "size": 3}}, _img())
    f = o.check(r)
    assert len(f) == 1
    assert f[0]["dedup"].startswith("inode:")
    assert "/ghost" in f[0]["detail"]


def test_no_image_means_no_claim():
    o = InodeAccountingOracle()
    r = _Round({"/a": {"type": "file", "size": 9}}, None)
    assert not o.applies(r)
    assert orphaned_names(r) == []


def test_a_crashed_boot_is_not_judged():
    """A panic never reached umount, so the listing describes a dirty image."""
    o = InodeAccountingOracle()
    r = _Round({"/ghost": {"type": "file", "size": 3}}, _img())
    r.crashed = True
    assert not o.applies(r)


def test_a_file_created_this_round_is_not_an_orphan():
    """The listing describes the image the guest left, so the inode lookup
    must use that image. Looking in the mounted fixture reported every file
    the program created -- measured on 122: /d1/empty/node had inode 22 in the
    post image and was reported in 5 of 5 rounds."""
    o = InodeAccountingOracle()
    base = _img()                                  # has only "a"
    post = _tpv.make_image({"a": (1000, b"content-a"),
                            "node": (0, b"")})     # created this round
    r = _Round({"/a": {"type": "file", "size": 9},
                "/node": {"type": "file", "size": 0}},
               base, post_image=post)
    assert o.check(r) == []


def test_without_a_post_image_there_is_no_evidence():
    o = InodeAccountingOracle()
    r = _Round({"/ghost": {"type": "file", "size": 3}}, _img(),
               post_image=False)                  # None, not the fixture
    r.post_image = None
    assert not o.applies(r)
    assert o.check(r) == []
