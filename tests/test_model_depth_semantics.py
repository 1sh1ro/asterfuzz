"""Semantics the depth campaign's L2 divergences asked for, in the shapes
the campaign actually reached.

Each test pins one errno family from the live run and arm E (2026-10-12):

  * the executor's stdio descriptors are real: close(0) succeeds, lseek(0)
    is ESPIPE, ftruncate(0) is EINVAL -- and a literal fd number reaches the
    descriptor the model is tracking, because the kernel numbers opens from
    3 once stdio is seated;
  * O_CREAT naming an existing directory is EISDIR whatever the access mode;
  * lseek on a fifo is ESPIPE, and on a regular file SEEK_DATA/SEEK_HOLE
    past EOF is ENXIO (the kernel answers EINVAL -- a candidate, not a
    model fix);
  * linkat and statx validate their flag words before looking at anything;
  * setxattr's declared size is capped with E2BIG before the name is parsed
    and before flag-word validation;
  * fremovexattr of system.*/trusted.* as a non-root uid is EACCES before
    the attribute is looked up, and reading user.* on an unreadable inode
    is EACCES before ENODATA;
  * read past a buffer's mapping is EFAULT, and so is utimensat with a
    times pointer mapped for less than the 32-byte pair;
  * mkdirat over 'x/..' requires x to exist -- '..' is resolved left to
    right, not lexically.
"""
from oracle import syscalls as S  # noqa: F401  (registers the vocabulary)
from oracle.model import (SysReplay, Tree, shadow_tree, E_OK, E_INVAL,
                          E_ACCES, E_AGAIN, E_BADF, E_FAULT, E_ESPIPE,
                          E_ISDIR, E_NOENT, E_XATTR_E2BIG, E_NODEV)
from oracle.program import Program, Arg, Syscall

AT_FDCWD = (1 << 64) - 100
O_RDONLY, O_RDWR, O_CREAT = 0o0, 0o2, 0o100
O_NONBLOCK = 0o4000


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    t.nodes["d1/priv"] = t._node("file", mode=0o000, uid=0, size=10)
    t.nodes["d1/fifo"] = t._node("fifo", mode=0o644, uid=1000)
    t.nodes["empty"] = t._node("file", mode=0o644, uid=1000)
    t.nodes["many"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    return t


class P(str):
    """A marker for "mint a STRING variable holding this path"."""


class B:
    """A marker for "mint a buffer variable of this many bytes"."""
    def __init__(self, n):
        self.n = n


class FD:
    """A marker for "the descriptor variable of the preceding openat"."""


def _prog(calls):
    """Build a program; P(str) is a path variable, B(n) a buffer variable.

    An openat whose fd the program needs gets its ret_index wired to a LONG
    variable the later calls reference by index.
    """
    p = Program()
    out = []
    scs = []
    last_fd = None
    for name, args in calls:
        real = []
        for a in args:
            if isinstance(a, P):
                real.append(Arg.var(p.new_str(str(a))))
            elif isinstance(a, B):
                real.append(Arg.var(p.new_long(0) if a.n == 8
                                    else p.new_var(None, 3, a.n, b"")))
            elif isinstance(a, FD):
                real.append(Arg.var(last_fd))
            else:
                real.append(Arg.lit(a))
        sc = Syscall(S.NR[name], name, real)
        if name == "openat":
            last_fd = p.new_long(0)
            sc.ret_index = last_fd
            out.append(("openat", last_fd))
        scs.append(sc)
    p.syscalls = scs
    return p, out


def _replay(calls):
    p, opens = _prog(calls)
    rep = SysReplay(p, base=_tree()).replay()
    return rep, p, opens


def _open_then(op_name, op_args, path="d1/a_rw", flags=O_RDWR,
               uid=None, extra=()):
    calls = []
    if uid:
        calls.append(("setresuid", [uid, uid, uid]))
    calls.append(("openat", [AT_FDCWD, P(path), flags, 0o644]))
    calls.append((op_name, op_args))
    calls.extend(extra)
    return _replay(calls)


# -- the executor's stdio ------------------------------------------------------

def test_stdio_close_zero_succeeds():
    rep, _, _ = _replay([("close", [0])])
    assert rep.expects == [E_OK]


def test_stdio_lseek_is_espipe():
    rep, _, _ = _replay([("lseek", [0, 0, 0])])
    assert rep.expects == [E_ESPIPE]


def test_stdio_ftruncate_is_einval():
    rep, _, _ = _replay([("ftruncate", [0, 100])])
    assert rep.expects == [E_INVAL]


def test_stdio_fsync_is_einval():
    rep, _, _ = _replay([("fsync", [0])])
    assert rep.expects == [E_INVAL]


def test_open_fd_is_reachable_by_its_kernel_number():
    """The first open is descriptor 3 (stdio seats 0-2); fchmod(3, ...) has
    to land on it -- mutations address descriptors by literal number."""
    rep, p, opens = _replay([
        ("openat", [AT_FDCWD, P("d1/a_rw"), O_RDWR, 0o644]),
        ("fchmod", [3, 0o600]),
    ])
    assert rep.expects[1] == E_OK
    # The replay runs against a private copy of the program, so the caller's
    # variables still hold their initial bytes. What the open produced is
    # visible in the replay's own descriptor table, not in the caller's
    # program: a replay that wrote the number back would have changed the
    # program the oracle is about to judge.
    replay = SysReplay(p, base=_tree())
    replay.replay()
    assert replay.by_num[3].path == "d1/a_rw"


# -- openat ---------------------------------------------------------------------

def test_openat_ocreat_on_an_existing_directory_is_eisdir():
    rep, _, _ = _replay([("openat", [AT_FDCWD, P("d1"), O_CREAT, 0o644])])
    assert rep.expects == [E_ISDIR]


# -- lseek ----------------------------------------------------------------------

def test_lseek_on_a_fifo_is_espipe():
    rep, _, _ = _replay([
        ("openat", [AT_FDCWD, P("d1/fifo"), O_RDONLY | O_NONBLOCK, 0]),
        ("lseek", [3, 0, 0]),
    ])
    assert rep.expects[1] == E_ESPIPE


def test_lseek_seek_hole_past_eof_is_einval_in_the_guest():
    """The guest does not know SEEK_HOLE: it answers EINVAL for a whence of
    4, whatever the offset.  Linux answers ENXIO past the end of the file.
    The model follows the guest, because the guest is what it predicts."""
    rep, _, _ = _replay([
        ("openat", [AT_FDCWD, P("d1/a_rw"), O_RDWR, 0o644]),
        ("lseek", [3, 1 << 40, 4]),
    ])
    assert rep.expects[1] == 22         # EINVAL


# -- flag words ------------------------------------------------------------------

def test_linkat_rejects_unknown_flag_bits():
    rep, _, _ = _replay([
        ("linkat", [AT_FDCWD, P("d1/a_rw"), AT_FDCWD, P("d1/z"), 2048]),
    ])
    assert rep.expects == [E_INVAL]


def test_linkat_plain_flags_still_link():
    rep, _, _ = _replay([
        ("linkat", [AT_FDCWD, P("d1/a_rw"), AT_FDCWD, P("d1/z"), 0]),
    ])
    assert rep.expects == [E_OK]


def test_statx_rejects_unknown_flag_bits():
    rep, _, _ = _replay([
        ("statx", [AT_FDCWD, P("d1/a_rw"), 0x400, 0x7ff, B(256)]),
    ])
    assert rep.expects == [E_INVAL]


# -- xattr ordering ---------------------------------------------------------------

def test_setxattr_e2big_precedes_the_name_check():
    """A declared size past the cap is E2BIG even though the name would be
    EOPNOTSUPP -- the kernel caps the size at the syscall's entry."""
    rep, _, _ = _replay([
        ("setxattr", [P("d1/a_rw"), P("badname"), B(8), 100000, 0]),
    ])
    assert rep.expects == [E_XATTR_E2BIG]


def test_setxattr_invalid_flag_bits_are_einval():
    rep, _, _ = _replay([
        ("setxattr", [P("d1/a_rw"), P("user.k"), B(8), 10, 11]),
    ])
    assert rep.expects == [E_INVAL]


def test_fremovexattr_system_namespace_needs_cap_sys_admin():
    rep, _, _ = _open_then(
        "fremovexattr", [3, P("system.posix_acl_access")], uid=1000)
    assert rep.expects[2] == E_ACCES


def test_fgetxattr_user_read_denied_is_eacces():
    """The descriptor was opened as root; reading user.* through it after
    dropping to uid 1000 re-checks permission with the new credentials --
    the held-fd rule the read/write side has does not extend to xattr."""
    rep, _, _ = _replay([
        ("openat", [AT_FDCWD, P("d1/priv"), O_RDONLY, 0]),
        ("setresuid", [1000, 1000, 1000]),
        ("fgetxattr", [FD(), P("user.comment"), B(8), 8]),
    ])
    assert rep.expects[2] == E_ACCES


# -- buffer mapping ----------------------------------------------------------------

def test_read_faults_past_the_buffer_mapping():
    rep, _, _ = _replay([
        ("openat", [AT_FDCWD, P("d1/a_rw"), O_RDWR, 0o644]),
        ("read", [3, B(8), 100]),
    ])
    assert rep.expects[1] == E_FAULT


def test_utimensat_faults_on_a_short_times_variable():
    rep, _, _ = _replay([
        ("utimensat", [AT_FDCWD, P("d1/a_rw"), B(8), 0]),
    ])
    assert rep.expects == [E_FAULT]


# -- '..' resolution -----------------------------------------------------------------

def test_mkdirat_dotdot_requires_the_intermediate():
    rep, _, _ = _replay([
        ("mkdirat", [AT_FDCWD, P("d1/nx/../b"), 0o755]),
    ])
    assert rep.expects == [E_NOENT]


def test_mkdirat_dotdot_over_an_existing_dir_still_resolves():
    rep, _, _ = _replay([
        ("mkdirat", [AT_FDCWD, P("many/../b"), 0o755]),
    ])
    assert rep.expects == [E_OK]


# -- shadow replay --------------------------------------------------------------------

def _trace(*rows):
    return [{"name": n, "errno": e, "ret": r}
            for (n, e, r) in rows]


def test_shadow_replay_builds_the_tree_from_kernel_answers():
    p, _ = _prog([
        ("openat", [AT_FDCWD, P("d1/x"), O_CREAT | O_RDWR, 0o644]),
        ("write", [FD(), B(8), 100]),
    ])
    t = shadow_tree(p, _tree(), _trace(("openat", 0, 3), ("write", 0, 100)))
    assert t is not None and t.nodes["d1/x"]["size"] == 100


def test_shadow_replay_skips_failed_ops():
    p, _ = _prog([
        ("openat", [AT_FDCWD, P("d1/x"), O_CREAT | O_RDWR, 0o644]),
        ("write", [FD(), B(8), 100]),
    ])
    t = shadow_tree(p, _tree(), _trace(("openat", 0, 3), ("write", 22, -22)))
    assert t is not None and t.nodes["d1/x"]["size"] == 0


def test_shadow_replay_refuses_an_unresolvable_descriptor():
    """A write whose fd comes from nowhere (no var was wired to receive the
    open's return) cannot be attributed -- the tree would drift."""
    p = Program()
    pa = p.new_str("d1/x")
    fd = p.new_long(0)
    p.syscalls = [
        Syscall(S.NR["openat"], "openat",
                [Arg.lit(AT_FDCWD), Arg.var(pa), Arg.lit(O_CREAT | O_RDWR),
                 Arg.lit(0o644)]),                       # no ret_index wiring
        Syscall(S.NR["write"], "write",
                [Arg.var(fd), Arg.lit(0), Arg.lit(100)]),
    ]
    t = shadow_tree(p, _tree(), _trace(("openat", 0, 3), ("write", 0, 100)))
    assert t is None


def test_shadow_replay_needs_a_full_trace():
    p, _ = _prog([
        ("openat", [AT_FDCWD, P("d1/x"), O_CREAT | O_RDWR, 0o644]),
        ("write", [3, B(8), 100]),
    ])
    tr = _trace(("openat", 0, 3), ("write", 0, 100))
    tr.append(None)
    assert shadow_tree(p, _tree(), tr) is None


# -- the 2h run's errno false positives --------------------------------------

def test_read_at_eof_with_a_count_past_the_buffer_is_not_efault():
    """Only the bytes that move are copied; at EOF none move, so count is
    never looked at. The model inspected the whole count and demanded
    EFAULT for every 12288-byte read of an empty file (read:14:0)."""
    rep, _, _ = _open_then("read", [3, B(8), 12288], path="empty")
    assert rep.expects == [E_OK, E_OK]

def test_nonblocking_read_of_an_empty_fifo_is_eagain():
    """Flags carry O_NONBLOCK and nothing ever writes the fifo; the kernel
    answered EAGAIN where a size-0 regular file model answered 0."""
    rep, _, _ = _open_then("read", [3, B(8), 8], path="d1/fifo",
                           flags=O_RDWR | O_NONBLOCK)
    assert rep.expects == [E_OK, E_AGAIN]

def test_o_excl_without_o_creat_is_ignored_on_a_regular_path():
    """Linux only rejects an existing name when both bits are set; O_EXCL
    alone is undefined and ignored for a non-block-device path."""
    rep, _, _ = _replay([
        ("openat", [AT_FDCWD, P("d1/a_rw"), 0o200, 0o644]),
    ])
    assert rep.expects == [E_OK]

def test_fchownat_rejects_a_flag_bit_linux_does_not_allow():
    """AT_SYMLINK_FOLLOW (0x400) is not in fchownat's mask; the kernel's
    EINVAL is correct (fchownat:0:22 and fchownat:1:22)."""
    rep, _, _ = _replay([
        ("fchownat", [AT_FDCWD, P("d1/a_rw"), 1000, 1000, 0x1500]),
    ])
    assert rep.expects == [E_INVAL]

def test_sendfile_with_an_invalid_offset_pointer_faults():
    """A literal offset is never a mapped address; NULL alone means "use the
    descriptor's position". The model ignored the argument and expected
    success (sendfile:0:14)."""
    rep, _, _ = _replay([
        ("openat", [AT_FDCWD, P("d1/a_rw"), O_RDWR, 0o644]),
        ("sendfile", [3, 3, 0xFFFFFFFF, 3]),
    ])
    assert rep.expects == [E_OK, E_FAULT]

def test_fallocate_on_the_console_is_enodev():
    """fd 0 is the executor's console, a character device, and a character
    device answers ENODEV -- the object type, not EBADF.

    The model used to answer EBADF here, because a descriptor that is not
    open onto anything in the tree was treated as a bad descriptor without
    looking at what kind of object the descriptor was. Measured on Linux
    5.15 on a terminal, and on the guest: fallocate(console, mode 0) ->
    ENODEV (19).
    """
    rep, _, _ = _replay([("fallocate", [0, 0, 0, 4096])])
    assert rep.expects == [E_NODEV]
