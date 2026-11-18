"""mknodat books the node as the type S_IFMT names.

L2 never sees the difference -- mknod succeeds either way -- but L3 compares
the model's tree against the guest's `ls -laR` listing, where each type prints
as its own letter. A socket booked as a regular file is reported as a type
mismatch on every round that creates one.

The regression, end to end: the 2-hour ext2 campaign on 122 saved case
l3-integrity-b7a8eeb1574eef12, whose op 7 is
    mknodat(path="d1/empty/x", mode=0xbacccbd4)
S_IFMT of that mode is 0o140000 (socket); the guest's listing printed `s` and
the model's tree said "file".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.model import SysReplay, Tree              # noqa: E402
from oracle.program import Program, Arg, Syscall       # noqa: E402

AT_FDCWD = -100


def _prog_with_mknod(mode):
    p = Program()
    path = p.new_str("x")
    p.syscalls = [Syscall(259, "mknodat",
                          [Arg(value=AT_FDCWD), Arg(index=path, is_variable=1),
                           Arg(value=mode), Arg(value=0)])]
    return p


def _base_tree():
    return Tree()


def test_a_socket_mode_books_a_socket_node():
    rep = SysReplay(_prog_with_mknod(0o140644), _base_tree()).replay()
    assert rep.expects[0] == 0
    node = rep.final_tree.get("x")
    assert node is not None
    assert node["type"] == "sock"


def test_a_fifo_mode_books_a_fifo_node():
    rep = SysReplay(_prog_with_mknod(0o010644), _base_tree()).replay()
    assert rep.final_tree["x"]["type"] == "fifo"


def test_a_char_device_books_a_chr_node():
    rep = SysReplay(_prog_with_mknod(0o020644), _base_tree()).replay()
    assert rep.final_tree["x"]["type"] == "chr"


def test_a_block_device_books_a_blk_node():
    rep = SysReplay(_prog_with_mknod(0o060644), _base_tree()).replay()
    assert rep.final_tree["x"]["type"] == "blk"


def test_an_absent_type_still_books_a_file():
    rep = SysReplay(_prog_with_mknod(0o000644), _base_tree()).replay()
    assert rep.final_tree["x"]["type"] == "file"


def test_a_symlink_type_is_still_einval():
    """S_IFLNK is rejected: mknod cannot create a symlink."""
    rep = SysReplay(_prog_with_mknod(0o120644), _base_tree()).replay()
    assert rep.expects[0] == 22
