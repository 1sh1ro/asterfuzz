"""The measured lseek table of the guest, as a regression test.

The table below was measured in the guest itself: a program was built for
each cell, run against Asterinas, and the answer read back from the
executor's trace.  Only the programs that came back *byte-identical* to the
one that was sent were used, so a mutated program cannot be mistaken for
the probe it came from.

The guest's table:

    lseek(fd, 0,    SEEK_SET)      OK
    lseek(fd, 0,    SEEK_CUR)      OK
    lseek(fd, 0,    SEEK_END)      OK
    lseek(fd, 4096, SEEK_SET)      OK      (past the end is fine)
    lseek(fd, 4096, SEEK_CUR)      OK
    lseek(fd, 4096, SEEK_END)      OK
    lseek(fd, -10,  SEEK_SET)      EINVAL  (a negative offset)
    lseek(fd, 0,    SEEK_DATA)     EINVAL  (the guest does not know 3)
    lseek(fd, 0,    SEEK_HOLE)     EINVAL  (nor 4)
    lseek(fd, 4096, SEEK_HOLE)     EINVAL
    lseek(fd, 0,    -1)            EINVAL
    lseek(badfd, 0, SEEK_SET)      EBADF
    lseek(badfd, 0, SEEK_HOLE)     EINVAL  (the whence is checked first)
    lseek(dirfd, 0, SEEK_SET)      OK      (a directory is seekable)

Three things here are not what Linux does, and the model used to do what
Linux does:

* **The guest knows only the three classic whences.**  Linux answers
  SEEK_DATA and SEEK_HOLE; the guest answers EINVAL for both, and for
  every whence of 5, 6 or -1.  The model used to answer ENXIO for a
  SEEK_DATA past the end and OK for one inside the file.

* **The whence is checked before the descriptor.**  A lseek on a
  descriptor that was never opened is EBADF for whence 0 and EINVAL for
  whence 4.  The model used to answer EBADF for both, because it looked
  the descriptor up first.

* **A directory is seekable.**  The guest answers OK; Linux answers
  ESPIPE.  The model used to answer ESPIPE, from Linux's rule that a
  thing that is not a regular file has no offset.

The model predicts the guest, so the guest's table is the one pinned here.
The Linux table stays pinned too, in `test_model_vs_linux.py`, as the
record of what the other kernel does.
"""

import pytest

from oracle.model.syscalls import SysReplay
from oracle.model.tree import Tree
from oracle.program import Arg, Program, Syscall

NR_OPENAT = 257
NR_LSEEK = 8

E_OK = 0
E_BADF = 9
E_INVAL = 22
E_ESPIPE = 29

AT_FDCWD = -100
O_RDONLY = 0
O_RDWR = 2

# The guest's own table: {whence: the answer} for a regular file.
GUEST_WHENCE = {
    0: E_OK,
    1: E_OK,
    2: E_OK,
    3: E_INVAL,       # SEEK_DATA
    4: E_INVAL,       # SEEK_HOLE
    5: E_INVAL,
    6: E_INVAL,
}


def _tree():
    """The tree the probes were measured on."""
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    return t


def _lseek(path, offset, whence, open_flags=O_RDWR, fd_value=None):
    """openat(path) then lseek(fd, offset, whence)."""
    p = Program()
    pv = p.new_str(path)
    fd = p.new_var("fd", 0x01, 8,
                   fd_value.to_bytes(8, "little") if fd_value is not None
                   else b"\0" * 8)
    calls = []
    if fd_value is None:
        calls.append(Syscall(NR_OPENAT, "openat",
                              [Arg(value=AT_FDCWD), Arg(index=pv, is_variable=1),
                               Arg(value=open_flags), Arg(value=0o644)],
                              ret_index=fd))
    calls.append(Syscall(NR_LSEEK, "lseek",
                          [Arg(index=fd, is_variable=1), Arg(value=offset),
                           Arg(value=whence)]))
    p.syscalls = calls
    return p


def _answer(prog):
    rep = SysReplay(prog, base=_tree()).replay()
    return rep.expects[-1]


# -- the whence table -----------------------------------------------------------

@pytest.mark.parametrize("whence,expected", sorted(GUEST_WHENCE.items()))
def test_the_guests_whence_table(whence, expected):
    """Every whence the guest was asked about, with the answer it gave."""
    assert _answer(_lseek("d1/a_rw", 0, whence)) == expected


def test_seek_hole_inside_the_file_is_einval_not_ok():
    """Linux answers OK here. The guest answers EINVAL."""
    assert _answer(_lseek("d1/a_rw", 10, 4)) == E_INVAL


def test_seek_data_past_the_end_is_einval_not_enxio():
    """Linux answers ENXIO here. The guest answers EINVAL."""
    assert _answer(_lseek("d1/a_rw", 200, 3)) == E_INVAL


def test_seek_hole_past_the_end_is_einval_not_enxio():
    assert _answer(_lseek("d1/a_rw", 200, 4)) == E_INVAL


# -- the order of the checks -----------------------------------------------------

def test_the_whence_is_checked_before_the_descriptor():
    """A descriptor that was never opened, with a whence the guest knows."""
    assert _answer(_lseek("d1/a_rw", 0, 0, fd_value=999)) == E_BADF


def test_the_whence_is_checked_before_the_descriptor_even_when_it_is_bad():
    """The same descriptor, with a whence the guest does not know: the
    whence is refused first, so the answer is EINVAL and not EBADF."""
    assert _answer(_lseek("d1/a_rw", 0, 4, fd_value=999)) == E_INVAL


# -- the offsets -----------------------------------------------------------------

def test_a_seek_past_the_end_is_ok():
    """The guest does not object to an offset past the end of the file."""
    assert _answer(_lseek("d1/a_rw", 4096, 0)) == E_OK
    assert _answer(_lseek("d1/a_rw", 4096, 1)) == E_OK
    assert _answer(_lseek("d1/a_rw", 4096, 2)) == E_OK


def test_a_negative_offset_is_einval():
    assert _answer(_lseek("d1/a_rw", -10, 0)) == E_INVAL


# -- the file type ----------------------------------------------------------------

def test_a_directory_is_seekable_in_the_guest():
    """Linux answers ESPIPE on a directory. The guest answers OK."""
    assert _answer(_lseek("d1", 0, 0, open_flags=O_RDONLY)) == E_OK
