"""What the shadow replay learns from the kernel's own answers.

Three shapes the 2h run on 122 turned into false L3 findings:

  * every mknodat node was recorded as a regular file, so the guest's fifo,
    socket and char-device creations were reported as type mismatches;
  * truncate() on a symlink was credited to the link, so the target's size
    looked stale (`/f1: 4096 != 16`);
  * pwrite/pread moved the file position, which shifted every later write and
    grew the expected size past the disk's.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle import syscalls as S
from oracle.model import Tree, shadow_tree
from oracle.program import Arg, Program, Syscall

AT_FDCWD = (1 << 64) - 100

def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, nlink=2)
    t.nodes["f1"] = t._node("file", mode=0o664, size=16)
    t.nodes["d1/link"] = t._node("symlink", target="../f1")
    t.nodes["d1/f"] = t._node("file", mode=0o664, size=0)
    return t

def _ok(ret=0):
    return {"errno": 0, "ret": ret, "md5": None}

def test_mknodat_records_the_type_its_mode_asks_for():
    p = Program()
    path = p.new_str("d1/pipe")
    p.syscalls = [Syscall(S.NR["mknodat"], "mknodat",
                          [Arg.lit(AT_FDCWD), Arg.var(path),
                           Arg.lit(0o010000 | 0o644), Arg.lit(0)])]
    sh = shadow_tree(p, _tree(), [_ok()])
    assert sh is not None and sh.nodes["d1/pipe"]["type"] == "fifo"

def test_mknodat_mode_zero_is_a_regular_file():
    """S_IFMT=0 is unspecified, and mknodat creates a regular file."""
    p = Program()
    path = p.new_str("d1/node")
    p.syscalls = [Syscall(S.NR["mknodat"], "mknodat",
                          [Arg.lit(AT_FDCWD), Arg.var(path),
                           Arg.lit(0), Arg.lit(0)])]
    sh = shadow_tree(p, _tree(), [_ok()])
    assert sh is not None and sh.nodes["d1/node"]["type"] == "file"

def test_truncate_through_a_symlink_sizes_the_target():
    p = Program()
    path = p.new_str("d1/link")
    p.syscalls = [Syscall(S.NR["truncate"], "truncate",
                          [Arg.var(path), Arg.lit(4096)])]
    sh = shadow_tree(p, _tree(), [_ok()])
    assert sh.nodes["f1"]["size"] == 4096
    assert sh.nodes["d1/link"]["size"] == 0

def test_pwrite_does_not_move_the_file_position():
    p = Program()
    path = p.new_str("d1/f")
    buf = p.new_buf()
    p.syscalls = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(AT_FDCWD), Arg.var(path), Arg.lit(0o2), Arg.lit(0)],
                ret_index=0),
        Syscall(S.NR["pwrite64"], "pwrite64",
                [Arg.var(0), Arg.var(buf), Arg.lit(4), Arg.lit(1000)]),
        Syscall(S.NR["write"], "write",
                [Arg.var(0), Arg.var(buf), Arg.lit(4)]),
    ]
    sh = shadow_tree(p, _tree(), [_ok(3), _ok(4), _ok(4)])
    assert sh.nodes["d1/f"]["size"] == 1004

def test_openat_with_o_trunc_empties_the_file():
    p = Program()
    path = p.new_str("d1/f")
    p.syscalls = [Syscall(S.NR["openat"], "openat",
                          [Arg.lit(AT_FDCWD), Arg.var(path),
                           Arg.lit(0o2 | 0o1000), Arg.lit(0)],
                          ret_index=0)]
    sh = shadow_tree(p, _tree(), [_ok(3)])
    assert sh.nodes["d1/f"]["size"] == 0

def test_linkat_with_follow_links_the_target():
    p = Program()
    old, new = p.new_str("d1/link"), p.new_str("d1/hard")
    p.syscalls = [Syscall(S.NR["linkat"], "linkat",
                          [Arg.lit(AT_FDCWD), Arg.var(old), Arg.lit(AT_FDCWD),
                           Arg.var(new), Arg.lit(0x400)])]
    sh = shadow_tree(p, _tree(), [_ok()])
    assert sh.nodes["d1/hard"]["type"] == "file"
