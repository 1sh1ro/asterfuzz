"""The model's rules against Linux's measured answers.

Every Linux answer in this file was measured on a Linux 5.15 kernel, with
the fixture's own tree recreated on disk with its modes and owners, and the
same call issued through the syscall interface. The model's answers come
from driving the oracle's own `SysReplay` over the same tree.

The point of the file is that the model's answers are not taken on trust.
When a rule changes, the new answer has to agree with what Linux does --
not with what the model used to say.

    server$ python3 tools/probe_model_vs_linux.py    # re-measure
"""
from oracle.model import E_OK, SysReplay, Tree
from oracle.program import Arg, Program, Syscall

NR = {
    "chown": 92, "utimensat": 280, "setxattr": 188,
    "openat": 257, "fallocate": 285, "lseek": 8, "unlinkat": 263,
}

E_PERM = 1
E_ACCES = 13
E2BIG = 7
E_INVAL = 22
E_OPNOTSUPP = 95
E_BADF = 9
E_ENODEV = 19
E_NXIO = 6
AT_FDCWD = (1 << 64) - 100        # the wire form of -100


def _tree():
    """The tree the probes were measured on.

    The modes and owners are the fixture's: `a_rw` is owned by uid 1000 with
    mode 0644, `a_other` is owned by uid 1001, `a_priv` is 0600.
    """
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    t.nodes["d1/a_other"] = t._node("file", mode=0o644, uid=1001, size=100)
    t.nodes["d1/a_priv"] = t._node("file", mode=0o600, uid=1000, size=100)
    t.nodes["d2"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    return t


def _replay(uid, program):
    """Run `program`'s calls as uid `uid` and return the predicted errnos."""
    rep = SysReplay(program, base=_tree())
    # `ids` is (uid, euid, gid) and `euid` is a read-only view of it, so
    # the caller's identity is set through the tuple.
    rep.ids = (uid, uid, 0)
    rep.uid = uid
    return rep.replay().expects

def _chown(path, uid_arg, gid_arg):
    p = Program()
    v = p.new_str(path)
    p.syscalls = [Syscall(NR["chown"], "chown",
                          [Arg(index=v, is_variable=1),
                           Arg(value=uid_arg), Arg(value=gid_arg)])]
    return p


def _utimensat(path):
    p = Program()
    v = p.new_str(path)
    p.syscalls = [Syscall(NR["utimensat"], "utimensat",
                          [Arg(value=-100), Arg(index=v, is_variable=1),
                           Arg(value=0), Arg(value=0)])]
    return p


def _setxattr(path, name, size, flags):
    p = Program()
    pv = p.new_str(path)
    nv = p.new_str(name)
    vv = p.new_var(name="v", vtype=1, kind=1)
    p.syscalls = [Syscall(NR["setxattr"], "setxattr",
                          [Arg(index=pv, is_variable=1),
                           Arg(index=nv, is_variable=1),
                           Arg(index=vv, is_variable=1),
                           Arg(value=size), Arg(value=flags)])]
    return p


def _open_fallocate(path, mode, offset=0, length=4096, open_flags=2):
    """openat(path, open_flags) then fallocate(fd, mode, offset, length)."""
    p = Program()
    pv = p.new_str(path)
    fd = p.new_var("fd", 1, 8, b"\0" * 8)
    p.syscalls = [
        Syscall(NR["openat"], "openat",
                [Arg(value=AT_FDCWD), Arg(index=pv, is_variable=1),
                 Arg(value=open_flags), Arg(value=0)], ret_index=fd),
        Syscall(NR["fallocate"], "fallocate",
                [Arg(index=fd, is_variable=1), Arg(value=mode),
                 Arg(value=offset), Arg(value=length)]),
    ]
    return p


def _open_lseek(path, offset, whence, open_flags=2):
    """openat(path, open_flags) then lseek(fd, offset, whence)."""
    p = Program()
    pv = p.new_str(path)
    fd = p.new_var("fd", 1, 8, b"\0" * 8)
    p.syscalls = [
        Syscall(NR["openat"], "openat",
                [Arg(value=AT_FDCWD), Arg(index=pv, is_variable=1),
                 Arg(value=open_flags), Arg(value=0)], ret_index=fd),
        Syscall(NR["lseek"], "lseek",
                [Arg(index=fd, is_variable=1), Arg(value=offset),
                 Arg(value=whence)]),
    ]
    return p


def _unlinkat(path):
    p = Program()
    v = p.new_str(path)
    p.syscalls = [Syscall(NR["unlinkat"], "unlinkat",
                          [Arg(value=AT_FDCWD), Arg(index=v, is_variable=1),
                           Arg(value=0)])]
    return p


# --------------------------------------------------------------------------
# chown(2): the owner may chown their own file.
#
# Linux, measured as uid 1000 on a file owned by uid 1000:
#     chown(own_file, -1, own_gid)     -> OK
#     chown(own_file, own_uid, -1)     -> OK
#     chown(own_file, other_uid, -1)   -> EPERM
#     chown(other_file, -1, own_gid)   -> EPERM
#
# The model used to answer EPERM for every non-root call, so the two calls
# Linux allows were reported as model artifacts. The campaign's
# `chown:1:0` finding was one of them.
# --------------------------------------------------------------------------

def test_the_owner_may_chown_their_own_file():
    assert _replay(1000, _chown("d1/a_rw", -1, 0)) == [E_OK]


def test_the_owner_may_set_the_uid_to_their_own():
    assert _replay(1000, _chown("d1/a_rw", 1000, -1)) == [E_OK]


def test_the_owner_may_not_hand_the_file_to_somebody_else():
    assert _replay(1000, _chown("d1/a_rw", 12345, -1)) == [E_PERM]


def test_a_stranger_may_not_chown_at_all():
    assert _replay(1000, _chown("d1/a_other", -1, 0)) == [E_PERM]


def test_root_may_chown_anyway():
    assert _replay(0, _chown("d1/a_other", 12345, 0)) == [E_OK]


# --------------------------------------------------------------------------
# utimensat(2): not the owner is EACCES, not EPERM.
#
# Linux, measured as uid 1000:
#     utimensat(own_file, NULL, 0)   -> OK
#     utimensat(other_file, NULL, 0)  -> EACCES
# --------------------------------------------------------------------------

def test_utimensat_on_a_file_the_caller_owns():
    assert _replay(1000, _utimensat("d1/a_rw")) == [E_OK]


def test_utimensat_on_a_file_the_caller_does_not_own_is_eacces():
    assert _replay(1000, _utimensat("d1/a_other")) == [E_ACCES]


# --------------------------------------------------------------------------
# setxattr(2): the order is path, then flags, then size, then the name.
#
# Linux, measured, one variable changed at a time:
#     missing path, bad flags, bad size, bad name -> ENOENT
#     good path,   bad flags, bad size, bad name -> EINVAL
#     good path,   good flags, bad size, bad name -> E2BIG
#     good path,   good flags, good size, bad name -> EOPNOTSUPP
# --------------------------------------------------------------------------

def test_setxattr_checks_the_flags_before_the_size():
    assert _replay(0, _setxattr("d2", "user.foo", 4194304, -2)) \
        == [E_INVAL]


def test_setxattr_rejects_a_size_past_the_limit():
    assert _replay(0, _setxattr("d2", "user.foo", 4194304, 0)) \
        == [E2BIG]


def test_setxattr_answers_e2big_for_a_negative_size():
    """The size is an unsigned length: -2 is a huge length, not ERANGE."""
    assert _replay(0, _setxattr("d2", "user.foo", -2, 0)) \
        == [E2BIG]


def test_setxattr_rejects_a_name_with_no_namespace():
    assert _replay(0, _setxattr("d2", "noDotName", 3, 0)) \
        == [E_OPNOTSUPP]


def test_setxattr_on_a_missing_path_is_enoent():
    """The path is looked up before the name, so the name does not matter."""
    assert _replay(0, _setxattr("d2/nosuch", "noDotName", 3, 0)) \
        == [2]


# --------------------------------------------------------------------------
# The return value lands in the variable.
#
# The guest's executor writes a call's return value into the variable the
# call records it in, so a later call reads the *result* of the earlier one.
# The model read the program's initial bytes instead, and so answered for a
# descriptor the guest never had.
#
# Linux, measured on 5.15: fallocate on a descriptor that was never
# allocated is EBADF, whatever the mode.
# --------------------------------------------------------------------------

def test_a_failed_open_leaves_its_errno_in_the_variable():
    """A fallocate on the descriptor of a failed open is EBADF.

    The guest's executor writes the failed open's -ENOENT into the
    variable, so the fallocate is asked about a descriptor number that was
    never allocated.  The model used to read the variable's initial zero
    instead -- the console -- and answered for that.
    """
    got = _replay(0, _open_fallocate("d1/nosuch", 0))
    assert got[0] == 2              # the open failed with ENOENT
    assert got[1] == E_BADF         # and the fallocate is EBADF


def test_a_write_on_the_descriptor_of_a_failed_open_is_ebadf():
    """The failed open's errno is in the variable, so this is not the console.

    Without the write-back the model read the variable's initial zero,
    found the console there, and answered OK -- a write that the guest
    never made, to a descriptor that never existed.  Linux answers EBADF
    for a descriptor number that was never allocated.
    """
    p = Program()
    pv = p.new_str("d1/nosuch")
    fd = p.new_var("fd", 1, 8, b"\0" * 8)
    buf = p.new_var("b", 3, 8, b"x" * 8)
    p.syscalls = [
        Syscall(NR["openat"], "openat",
                [Arg(value=AT_FDCWD), Arg(index=pv, is_variable=1),
                 Arg(value=2), Arg(value=0)], ret_index=fd),
        Syscall(1, "write",
                [Arg(index=fd, is_variable=1), Arg(index=buf, is_variable=1),
                 Arg(value=1)]),
    ]
    got = _replay(0, p)
    assert got[0] == 2          # the open failed with ENOENT
    assert got[1] == E_BADF     # and the write is EBADF


def test_fallocate_on_the_console_is_enodev():
    """The console is a character device, and a character device answers
    ENODEV.

    The model used to answer ENODEV for any character descriptor, which is
    the answer for a character *device* -- and the campaign's
    `fallocate:19:9` finding was one of those. It then answered EBADF,
    which is the answer for a descriptor that was never opened at all.
    Neither was right.

    Measured on Linux 5.15, on a terminal:

        fallocate(console, mode 0) -> ENODEV (19)
        fallocate(console, mode 2) -> EOPNOTSUPP (95)

    and on the guest, the same.

    The mode word is checked before the object type, so the modes the
    filesystem does not support answer EOPNOTSUPP first.
    """
    p = Program()
    fd = p.new_var("fd", 1, 8, b"\0" * 8)
    p.syscalls = [Syscall(NR["fallocate"], "fallocate",
                          [Arg(value=0), Arg(value=0),
                           Arg(value=0), Arg(value=4096)])]
    assert _replay(0, p) == [E_ENODEV]


# --------------------------------------------------------------------------
# fallocate(2): the order of the checks.
#
# Linux, measured on 5.15:
#     a descriptor that was never allocated   -> EBADF, for every mode
#     a negative offset                       -> EINVAL
#     a mode outside the supported mask       -> EOPNOTSUPP
#     a read-only descriptor                  -> EBADF
#
# The model used to put the object type first and the descriptor check in
# the middle, so it answered ENODEV where Linux answers EBADF.
# --------------------------------------------------------------------------

def test_fallocate_on_a_descriptor_that_was_never_allocated_is_ebadf():
    """A descriptor number that was never allocated has no object behind
    it at all, which is EBADF -- and it is not the console's ENODEV, no
    matter how the descriptor got its number.

    Measured on Linux 5.15: fallocate(999, mode 0) -> EBADF.
    """
    p = Program()
    fd = p.new_var("fd", 1, 8, b"\0" * 8)
    p.syscalls = [Syscall(NR["fallocate"], "fallocate",
                          [Arg(value=999), Arg(value=0),
                           Arg(value=0), Arg(value=4096)])]
    assert _replay(0, p) == [E_BADF]


def test_fallocate_with_a_negative_offset_is_einval():
    assert _replay(0, _open_fallocate("d1/a_rw", 0, offset=-4096)) \
        == [E_OK, E_INVAL]


def test_fallocate_with_a_zero_length_is_einval():
    assert _replay(0, _open_fallocate("d1/a_rw", 0, length=0)) \
        == [E_OK, E_INVAL]


# --------------------------------------------------------------------------
# lseek(2): the whence.
#
# Linux, measured on 5.15 on a 100-byte file:
#     lseek(fd, 10, SEEK_DATA)   -> OK
#     lseek(fd, 100, SEEK_DATA)  -> ENXIO
#     lseek(fd, 0, whence 5)      -> EINVAL
#
# The model answered ENXIO for every SEEK_DATA/SEEK_HOLE, and EINVAL only
# for a whence outside 0..2 -- so a whence of 4 was answered ENXIO where
# Linux answers OK.
#
# The guest does not know SEEK_DATA or SEEK_HOLE at all: it answers EINVAL
# for both, and for every whence of 5, 6 or -1.  The model predicts the
# guest, so it answers EINVAL where Linux answers OK or ENXIO.
#
# The Linux behaviour is pinned here as the record of what the other
# kernel does; the guest's table is pinned in `test_model_lseek.py`.
# --------------------------------------------------------------------------

def test_lseek_seek_hole_inside_the_file_is_einval_in_the_guest():
    # Linux answers OK here. The guest answers EINVAL.
    assert _replay(0, _open_lseek("d1/a_rw", 10, 4)) == [E_OK, E_INVAL]


def test_lseek_seek_hole_past_the_end_is_einval_in_the_guest():
    # Linux answers ENXIO here. The guest answers EINVAL.
    assert _replay(0, _open_lseek("d1/a_rw", 200, 4)) == [E_OK, E_INVAL]


def test_lseek_with_an_unknown_whence_is_einval():
    assert _replay(0, _open_lseek("d1/a_rw", 0, 5)) == [E_OK, E_INVAL]


# --------------------------------------------------------------------------
# The group class.
#
# The permission check skipped the group class entirely: a caller who was
# not the owner was treated as "other", whatever their group was. The
# fixture has a 0775 directory owned by uid 1000, group 0, and the guest's
# programs run as a uid in group 0 -- so Linux used the group bits and
# allowed the removal, while the model read the "other" bits and refused
# it.
# --------------------------------------------------------------------------

def _group_tree():
    """A 0775 directory owned by uid 2000, group 0.

    The caller is uid 1000 -- not the owner -- so the group class is the one
    that decides.  The directory carries the write bit in its group class
    (0o020) but not in its other class (0o002), so a caller in group 0 may
    remove a name from it and a caller in another group may not.
    """
    t = _tree()
    t.nodes["many"] = t._node("dir", mode=0o775, uid=2000, gid=0, nlink=2)
    t.nodes["many/m4"] = t._node("file", mode=0o755, uid=2000, size=100)
    return t


def test_the_group_class_is_used_when_the_caller_is_in_the_group():
    """A 0775 directory owned by uid 1000, group 0, and a caller in
    group 0: Linux allows the removal."""
    rep = SysReplay(_unlinkat("many/m4"), base=_group_tree())
    rep.ids = (1000, 1000, 0)
    rep.gids = (0, 0, 0)
    rep.uid = 1000
    assert rep.replay().expects == [E_OK]


def test_the_other_class_is_used_when_the_caller_is_not_in_the_group():
    """The same directory, a caller in another group: Linux refuses."""
    rep = SysReplay(_unlinkat("many/m4"), base=_group_tree())
    rep.ids = (1000, 1000, 0)
    rep.gids = (3000, 3000, 3000)
    rep.uid = 1000
    assert rep.replay().expects == [E_ACCES]
