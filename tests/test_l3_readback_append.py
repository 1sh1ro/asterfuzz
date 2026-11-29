"""An appending descriptor writes at the end of the file.

The readback oracle books a write at the position its descriptor is
sitting at.  On a descriptor opened with `O_APPEND` that is wrong: the
kernel puts the bytes at the end of the file whatever the descriptor's
position is, and the expectation has to place them there too.

The two disagree as soon as the file is longer than the descriptor's
position -- which is the normal case, because a file that was written
before the descriptor was opened is longer than zero.

Before the fix this produced a *false* readback mismatch: the model said
the bytes were at the beginning of the file, the kernel served them at the
end, and the oracle reported a write that had been lost.  The kernel was
right and the oracle was wrong.
"""

import hashlib
import importlib.util
import os

from oracle.checks.l3_readback import readback_mismatches
from oracle.expect import Expected
from oracle.program import Arg, Program, Syscall

_spec = importlib.util.spec_from_file_location(
    "_tpv",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "test_priv_invariant.py"))
_tpv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tpv)

NR_OPENAT = 257
NR_WRITE = 1
NR_LSEEK = 8

O_RDWR = 2
O_APPEND = 0o2000
AT_FDCWD = -100

ORIGINAL = b"the file already had these bytes in it\n"


def _round(flags, base_image, content=b"XYZ", seek_to=0):
    """A round that opens a file, seeks, and writes `content` to it."""
    p = Program()
    pv = p.new_str("a_rw")
    buf = p.new_var("buf", 0x03, 16, content + b"\0" * (16 - len(content)))
    fd = p.new_var("fd", 0x01, 8, b"\0" * 8)
    p.syscalls = [
        Syscall(NR_OPENAT, "openat",
                [Arg(value=AT_FDCWD), Arg(index=pv, is_variable=1),
                 Arg(value=flags), Arg(value=0o644)], ret_index=fd),
        Syscall(NR_LSEEK, "lseek",
                [Arg(index=fd, is_variable=1), Arg(value=seek_to),
                 Arg(value=0)]),
        Syscall(NR_WRITE, "write",
                [Arg(index=fd, is_variable=1), Arg(index=buf, is_variable=1),
                 Arg(value=len(content))]),
    ]
    trace = [
        {"name": "openat", "ret": 3, "errno": 0, "md5": None},
        {"name": "lseek", "ret": seek_to, "errno": 0, "md5": None},
        {"name": "write", "ret": len(content), "errno": 0, "md5": None},
    ]

    class R:
        pass

    r = R()
    r.prog = p
    r.ops = p.syscalls
    r.trace = trace
    r.base_image = base_image
    r.post_ct = {}
    r.hung = False
    r.crashed = False
    r.strict_image = True
    return r


def _base_image():
    """An ext2 image whose `d1/a_rw` already holds `ORIGINAL`."""
    return _tpv.make_image({"a_rw": (0, ORIGINAL)})


def test_an_appending_write_lands_at_the_end_of_the_file():
    base = _base_image()
    exp = Expected(base)
    assert exp.bytes_of("/a_rw") == ORIGINAL

    content = b"XYZ"
    r = _round(O_RDWR | O_APPEND, base, content=content)
    # The kernel appends: the file keeps what it had and gains the new
    # bytes at the end.
    r.post_ct = {"/a_rw": hashlib.md5(ORIGINAL + content).hexdigest()}

    assert readback_mismatches(r) == [], (
        "an appending write must be expected at the end of the file")


def test_a_seek_to_the_start_does_not_move_an_appending_write():
    base = _base_image()
    content = b"XYZ"
    # The descriptor is seeked to the start, but O_APPEND wins: the bytes
    # still go to the end.
    r = _round(O_RDWR | O_APPEND, base, content=content, seek_to=0)
    r.post_ct = {"/a_rw": hashlib.md5(ORIGINAL + content).hexdigest()}

    assert readback_mismatches(r) == []


def test_an_ordinary_write_still_lands_where_the_descriptor_is():
    """The append fix must not move a write that is not appending."""
    base = _base_image()
    content = b"XYZ"
    r = _round(O_RDWR, base, content=content, seek_to=0)
    # Without O_APPEND the bytes go where the descriptor is pointing.
    r.post_ct = {"/a_rw": hashlib.md5(content + ORIGINAL[len(content):]).hexdigest()}

    assert readback_mismatches(r) == []
