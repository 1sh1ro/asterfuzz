"""A write through a symlink must be credited to the target.

Three places resolved the path the *open* named: the shadow replay applied the
write to the link node (so the target's size looked unchanged and L3 reported
a mismatch), and the privilege check credited only the link (so a legitimate
root write looked unexplained and was reported as a vertical escalation). The
model itself already followed the link -- the two side channels did not.

Measured on 122: round 1 opened `d1/link` (-> ../f1), wrote through it, and
f1 grew from 16 to 5927 bytes. The oracle reported both a size mismatch on
`/f1` and `vertical /f1 ... no write to it succeeded`.
"""
import importlib.util
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle import ext2fmt, syscalls as S
from oracle.checks import l3_privilege
from oracle.imageread import Reader
from oracle.model import Tree, shadow_tree
from oracle.program import Arg, Program, Syscall


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_tpv = _load("_tpv3", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "test_priv_invariant.py"))


def _image_with_symlink(name="link", target="f1"):
    """make_image's fixture plus one symlink inode and one root dirent."""
    img = bytearray(_tpv.make_image({"f1": (1000, b"x" * 16)}))
    L = ext2fmt.parse(bytes(img))
    root_blk = L.block_ptrs(2)[0]
    base = root_blk * L.bs
    cur, last = 0, None
    while cur < L.bs:
        rec = struct.unpack_from("<H", img, base + cur + 4)[0]
        nlen = img[base + cur + 6]
        last = (cur, rec, nlen)
        cur += rec
    cur, _rec, nlen = last
    own = (8 + nlen + 3) & ~3
    struct.pack_into("<H", img, base + cur + 4, own)
    off = cur + own
    struct.pack_into("<I", img, base + off, 30)
    struct.pack_into("<H", img, base + off + 4, L.bs - off)
    img[base + off + 6] = len(name)
    img[base + off + 8:base + off + 8 + len(name)] = name.encode()
    ino = L.inode_off(30)
    struct.pack_into("<H", img, ino, 0xA1FF)          # S_IFLNK | 0777
    struct.pack_into("<H", img, ino + 2, 1000)
    struct.pack_into("<I", img, ino + 4, len(target))
    img[ino + 0x28:ino + 0x28 + len(target)] = target.encode()
    return bytes(img)


def test_reader_resolve_follows_the_final_symlink():
    img = _image_with_symlink()
    r = Reader(img)
    assert r.resolve("link") == "f1"
    assert r.resolve("f1") == "f1"
    try:
        r.resolve("missing")
    except ValueError:
        pass
    else:
        raise AssertionError("a missing path must not resolve")


def test_shadow_write_through_a_symlink_hits_the_target():
    t = Tree()
    t.nodes["f1"] = t._node("file", mode=0o664, size=16, uid=1000)
    t.nodes["d1"] = t._node("dir", mode=0o775, uid=1000, nlink=3)
    t.nodes["d1/link"] = t._node("symlink", target="../f1", uid=1000)
    p = Program()
    path, buf = p.new_str("d1/link"), p.new_buf()
    p.syscalls = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(-100), Arg.var(path), Arg.lit(2), Arg.lit(0)],
                ret_index=0),
        Syscall(S.NR["write"], "write",
                [Arg.var(0), Arg.var(buf), Arg.lit(100)], ret_index=-1),
    ]
    trace = [{"errno": 0, "ret": 3, "md5": None},
             {"errno": 0, "ret": 100, "md5": None}]
    sh = shadow_tree(p, t, trace)
    assert sh is not None
    assert sh.nodes["f1"]["size"] == 100
    assert sh.nodes["d1/link"]["size"] == 0


def test_privilege_credits_the_symlink_target():
    img = _image_with_symlink()
    p = Program()
    path, buf = p.new_str("link"), p.new_buf()
    p.syscalls = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(-100), Arg.var(path), Arg.lit(2), Arg.lit(0)],
                ret_index=0),
        Syscall(S.NR["write"], "write",
                [Arg.var(0), Arg.var(buf), Arg.lit(8)], ret_index=-1),
    ]
    class R:
        ops = p.syscalls
        prog = p
        base_image = img
        _fixture = None

        trace = [{"errno": 0, "ret": 3, "md5": None},
                 {"errno": 0, "ret": 8, "md5": None}]

        @property
        def fixture(self):
            if self._fixture is None:
                self._fixture = Reader(self.base_image)
            return self._fixture

    wrote = l3_privilege._successful_write_paths(R())
    assert "f1" in wrote, wrote
