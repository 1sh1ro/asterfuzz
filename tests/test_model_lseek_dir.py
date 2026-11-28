"""lseek works on a directory.

Linux tests FMODE_LSEEK before it reads whence, and only a pipe, a fifo or
a socket lack it. A *directory* is seekable: ext2 gives it an offset too.

Measured on Linux 5.15:

    lseek(dirfd, 0, SEEK_SET) -> 0
    lseek(dirfd, 0, SEEK_CUR) -> 0
    lseek(dirfd, 0, SEEK_END) -> LLONG_MAX
    lseek(fifo, 0, SEEK_SET)  -> ESPIPE
    lseek(socket, 0, SEEK_SET) -> ESPIPE

The model made a directory ESPIPE as well, so every program that seeked on
a directory fd was reported as a filesystem divergence with the model, not
the guest, at fault.
"""
from oracle import syscalls as S
from oracle.model import SysReplay, Tree, E_BADF, E_ESPIPE, E_OK
from oracle.model.tree import Fd
from oracle.program import Program, Arg, Syscall


def _lseek(kind, path, whence=0):
    """One lseek on a descriptor of the given kind; returns the errno."""
    p = Program()
    p.syscalls = [Syscall(S.NR["lseek"], "lseek",
                          [Arg.lit(3), Arg.lit(0), Arg.lit(whence)])]
    r = SysReplay(p)
    t = Tree()
    t.nodes["f1"] = t._node("file", mode=0o644, uid=0, gid=0, size=10)
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=0, gid=0)
    t.nodes["fifo"] = t._node("fifo", mode=0o644, uid=0, gid=0)
    t.nodes["sock"] = t._node("sock", mode=0o644, uid=0, gid=0)
    r.t = t
    r.by_num = {3: Fd(kind, path)}
    return r.replay().expects[0]


def test_a_directory_is_seekable():
    """A directory fd seeks, whatever the whence."""
    for whence in (0, 1, 2):
        assert _lseek("dir", "d1", whence) == E_OK, f"whence={whence}"


def test_a_fifo_and_a_socket_are_not_seekable():
    """Only a pipe, a fifo or a socket lack FMODE_LSEEK."""
    for kind, path in (("fifo", "fifo"), ("sock", "sock")):
        for whence in (0, 1, 2):
            assert _lseek(kind, path, whence) == E_ESPIPE, \
                f"{kind} whence={whence}"


def test_a_regular_file_is_still_seekable():
    """The rule that was already right stays right."""
    for whence in (0, 1, 2):
        assert _lseek("file", "f1", whence) == E_OK, f"whence={whence}"
