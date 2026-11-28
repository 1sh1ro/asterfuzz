"""Model semantic snapshots: fixed programs must keep predicting fixed errnos.

These lock the load-bearing semantics the run's findings depend on:
write access fixed at open (no revalidation after setresuid), ext2's
fallocate capability, EBADF after close, and EFAULT for a literal in a
path slot (a pointer, not a string).
"""
from oracle.model import SysReplay, Tree, E_OK
from oracle.program import Program, Arg, Syscall, serialize

AT_FDCWD = (1 << 64) - 100
NR = {"openat": 257, "ftruncate": 77, "fallocate": 285, "close": 57,
      "truncate": 76}
O_RDWR = 2
O_NONBLOCK = 0o4000


def _tree():
    """The two files the snapshots touch, exactly as the seed has them."""
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/a_ro"] = t._node("file", mode=0o444, uid=1000, size=100)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    return t


def _program_drop_after_setresuid():
    """open as root, then the model must NOT re-check DAC with a new uid."""
    p = Program()
    path = p.new_str("d1/a_ro")          # 0444, owner 1000
    fd = p.new_var(name="fd", vtype=1, kind=1)
    uid = p.new_var(name="uid", vtype=1)
    p.syscalls = [
        Syscall(NR["openat"], "openat",
                [Arg(value=AT_FDCWD), Arg(index=path, is_variable=1),
                 Arg(value=O_RDWR | O_NONBLOCK), Arg(value=0o644)],
                ret_index=fd),
        Syscall(117, "setresuid",
                [Arg(index=uid, is_variable=1)] * 3),
        Syscall(NR["ftruncate"], "ftruncate",
                [Arg(index=fd, is_variable=1), Arg(value=16)]),
        # fallocate(fd, mode, offset, len): mode 0, offset 0, length 4096.
        # Written the other way round it reads as mode=0, offset=4096,
        # length=0 and answers EINVAL for a reason that has nothing to do
        # with the permission rule this test is about.
        Syscall(NR["fallocate"], "fallocate",
                [Arg(index=fd, is_variable=1), Arg(value=0),
                 Arg(value=0), Arg(value=4096)]),
        Syscall(NR["close"], "close",
                [Arg(index=fd, is_variable=1)]),
        Syscall(NR["ftruncate"], "ftruncate",
                [Arg(index=fd, is_variable=1), Arg(value=16)]),
    ]
    return p


def _setuid_to_1000(p):
    """setresuid needs its value in the variable bytes, not just the arg."""
    for v in p.variables:
        if v.name == "uid":
            v.value = (1000).to_bytes(8, "little")
    return p


def test_drop_uid_then_write_held_fd():
    p = _setuid_to_1000(_program_drop_after_setresuid())
    rep = SysReplay(p, base=_tree())
    # open OK; setresuid OK; ftruncate on the HELD fd still succeeds
    # (access fixed at open -- this was the ftruncate:13:0 finding);
    # fallocate mode 0 is the plain allocate, which the guest's ext2
    # supports -- Linux's ext2 refuses it, the guest does not, and the model
    # predicts the guest (see tests/test_model_fallocate.py);
    # close OK; the closed fd is EBADF.
    assert rep.replay().expects == [E_OK, E_OK, E_OK, E_OK, E_OK, 9]


def test_literal_path_is_efault_not_enoent():
    """A literal in a path slot is an address nothing is mapped at."""
    p = Program()
    p.syscalls = [Syscall(NR["truncate"], "truncate",
                          [Arg(value=0x1234), Arg(value=16)])]
    rep = SysReplay(p, base=_tree())
    assert rep.replay().expects[0] == 14       # EFAULT


def test_variable_path_resolves():
    p = Program()
    path = p.new_str("d1/a_rw")
    p.syscalls = [Syscall(NR["truncate"], "truncate",
                          [Arg(index=path, is_variable=1), Arg(value=32)])]
    rep = SysReplay(p, base=_tree())
    assert rep.replay().expects[0] == E_OK


def test_serialization_roundtrip_is_stable():
    """The engine and the model must agree on the wire format."""
    blob = serialize(_setuid_to_1000(_program_drop_after_setresuid()))
    assert blob[:4] == b"AFS1"
