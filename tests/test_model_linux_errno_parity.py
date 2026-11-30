"""Three model families that answered differently from Linux.

Every answer here was measured on Linux 5.15 (the reference host), and the
model was wrong in a way the oracle then reported as a filesystem
divergence: the model said one errno, the guest said another, and the
oracle filed the difference as a kernel bug. The guest was right every
time.

  1. A descriptor argument is an `int`, and the kernel truncates it to 32
     bits before it looks the descriptor up. The model read the full
     64-bit word, so a descriptor number above 2^32 came back EBADF.

  2. A buffer argument is a pointer, and the kernel writes through it. A
     *literal* in that position is an address nothing is mapped at, so
     the write faults. The model ignored the pointer and predicted
     success.

  3. An empty path name is not the current directory and not the mount
     root: it is no name at all, and the kernel answers ENOENT. The model
     canonicalised it to the mount root and predicted success.

Each family's measured answer is in the test that pins it. The point of
these tests is not that the model agrees with this file -- it is that the
model agrees with the kernel, and this file is where the kernel's answers
were recorded.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import syscalls as S  # noqa: E402
from oracle.model import SysReplay, Tree  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402

AT_FDCWD = -100
E_OK, E_BADF, E_NOENT, E_NOTDIR, E_INVAL, E_FAULT = 0, 9, 2, 20, 22, 14


def _tree(paths=("x",)):
    t = Tree()
    for p in paths:
        t.nodes[p] = t._node("file")
    return t


def _one(name, args, tree=None, ret_index=-1):
    """The errno the model predicts for one call."""
    p = Program(buffers=False)
    p.syscalls = [Syscall(S.NR.get(name, 0), name, args, ret_index)]
    rp = SysReplay(p, base=tree if tree is not None else Tree())
    rep = rp.replay()
    assert rep.enabled, "%s has no model" % name
    return rep.expects[0]


def _with_path(path, name, args, tree=None, ret_index=-1, name_arg=None,
               buf_arg=None):
    """The errno the model predicts for a call whose path is a variable.

    `args` may contain the marker `_PATH`, which is replaced by a
    reference to the path variable. `name_arg` names the position of a
    second string argument -- the xattr name -- and gets its own string
    variable. `buf_arg` names the position of a buffer argument, which
    gets a mapped variable (the executor maps every variable, so a buffer
    that names one is a valid address).
    """
    p = Program(buffers=False)
    pv = p.new_path_str(path)
    real = []
    for i, a in enumerate(args):
        if name_arg is not None and i == name_arg:
            real.append(Arg.var(p.new_path_str("user.k")))
        elif buf_arg is not None and i == buf_arg:
            real.append(Arg.var(p.new_var(None, 0x03, 64, b"\0" * 64)))
        elif a is _PATH:
            real.append(Arg.var(pv))
        else:
            real.append(a)
    p.syscalls = [Syscall(S.NR.get(name, 0), name, real, ret_index)]
    rp = SysReplay(p, base=tree if tree is not None else Tree())
    rep = rp.replay()
    assert rep.enabled, "%s has no model" % name
    return rep.expects[0]


def _PATH(pv):
    """A marker replaced by a reference to the path variable."""
    return Arg.var(pv)



# --- 1. a descriptor argument is truncated to 32 bits ------------------------
#
# Measured on Linux 5.15:
#
#     close(0x100000000)  ->  0   (the low 32 bits are 0: stdin)
#     close(0x100000001)  ->  0   (the low 32 bits are 1: stdout)
#     close(0xffffffffffffffff) -> -1 errno=9 (EBADF)
#
# The first two close a descriptor the guest really has; the model said
# EBADF for all three.


def test_close_truncates_a_descriptor_to_32_bits():
    assert _one("close", [Arg.lit(0x100000000)]) == E_OK


def test_close_truncates_a_descriptor_to_32_bits_one():
    assert _one("close", [Arg.lit(0x100000001)]) == E_OK


def test_close_of_a_truncated_descriptor_that_is_not_open_is_ebadf():
    # 0xffffffff is not a descriptor, and truncating does not make it one.
    assert _one("close", [Arg.lit(0xFFFFFFFFFFFFFFFF)]) == E_BADF


def test_a_dirfd_is_truncated_to_32_bits():
    # The dirfd is an int too. 2^32 + 1 is descriptor 1 (stdout), which is
    # not a directory, so the kernel answers ENOTDIR -- not EBADF for a
    # descriptor that does not exist.
    #
    # Measured on Linux 5.15: openat(2^32 + 1, "x") -> ENOTDIR.
    assert _with_path("x", "openat",
                      [Arg.lit(0x100000000 + 1), _PATH, Arg.lit(0), Arg.lit(0)],
                      tree=_tree()) == E_NOTDIR


def test_a_negative_descriptor_is_not_truncated_into_an_open_one():
    # close(-1) is EBADF: the kernel checks the sign before it truncates.
    assert _one("close", [Arg.lit(-1)]) == E_BADF


# --- 2. a buffer argument is a pointer ---------------------------------------
#
# Measured on Linux 5.15, with a buffer of -7 (an address nothing is
# mapped at):
#
#     stat(path, -7)        -> EFAULT   when the path exists
#     stat(missing, -7)     -> ENOENT   the lookup comes first
#     statx(path, -7)       -> EFAULT   when the path exists
#     write(fd, -7, 0)      -> EFAULT   even with a count of zero
#     write(99, -7, 10)     -> EBADF    the descriptor comes first
#
# The model predicted success for the first, third and fourth.


def test_stat_with_an_unmapped_buffer_is_efault():
    assert _with_path("x", "stat", [_PATH, Arg.lit(-7)],
                      tree=_tree()) == E_FAULT


def test_the_path_lookup_comes_before_the_buffer_fault():
    assert _with_path("nope", "stat", [_PATH, Arg.lit(-7)],
                      tree=_tree()) == E_NOENT


def test_statx_with_an_unmapped_buffer_is_efault():
    assert _with_path("x", "statx",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0), Arg.lit(0),
                       Arg.lit(-7)], tree=_tree()) == E_FAULT


def test_write_with_an_unmapped_buffer_is_efault_even_at_count_zero():
    # The buffer is fault-checked before the count, so a count of zero does
    # not save the call.
    assert _one("write", [Arg.lit(0), Arg.lit(-7), Arg.lit(0)]) == E_FAULT


def test_the_descriptor_comes_before_the_buffer_fault():
    assert _one("write", [Arg.lit(99), Arg.lit(-7), Arg.lit(10)]) == E_BADF


def test_a_variable_buffer_is_not_a_fault():
    # The executor maps every variable, so a buffer that names one is a
    # valid address.
    p = Program(buffers=False)
    buf = p.new_var(None, 0x03, 64, b"\0" * 64)
    p.syscalls = [Syscall(S.NR["stat"], "stat",
                          [Arg.var(p.new_path_str("x")), Arg.var(buf)], -1)]
    rp = SysReplay(p, base=_tree())
    rep = rp.replay()
    assert rep.expects[0] == E_OK


def test_readlink_on_a_symlink_with_an_unmapped_buffer_is_efault():
    t = Tree()
    t.nodes["l"] = t._node("symlink", target="x")
    assert _with_path("l", "readlink", [_PATH, Arg.lit(-7), Arg.lit(100)],
                      tree=t) == E_FAULT


def test_readlink_on_a_regular_file_is_einval_before_the_buffer():
    # The kernel decides it is not a symlink before it copies anything, so
    # the buffer is never reached.
    assert _with_path("x", "readlink", [_PATH, Arg.lit(-7), Arg.lit(100)],
                      tree=_tree()) == E_INVAL


def test_getxattr_of_a_missing_attribute_is_enodata_not_efault():
    # No attribute: the kernel answers ENODATA before it copies anything.
    assert _with_path("x", "getxattr",
                      [_PATH, _PATH, Arg.lit(-7), Arg.lit(100)],
                      tree=_tree(), name_arg=1) == 61


def test_getxattr_of_a_present_attribute_with_an_unmapped_buffer_is_efault():
    t = Tree()
    t.nodes["x"] = t._node("file")
    t.nodes["x"]["xattrs"] = {"user.k": "v"}
    assert _with_path("x", "getxattr",
                      [_PATH, _PATH, Arg.lit(-7), Arg.lit(100)],
                      tree=t, name_arg=1) == E_FAULT


def test_listxattr_of_a_file_without_attributes_is_not_a_fault():
    # Nothing to copy, so the buffer is never touched.
    assert _with_path("x", "listxattr", [_PATH, Arg.lit(-7), Arg.lit(100)],
                      tree=_tree()) == E_OK


# --- 3. an empty path name is no name at all --------------------------------
#
# Measured on Linux 5.15, across eleven path-taking calls -- stat, access,
# getxattr, mkdirat, unlinkat, readlinkat, utimensat, truncate, chdir,
# statx and symlinkat -- the answer is ENOENT for all of them. And it
# comes before the dirfd is consulted: openat(99, "") is ENOENT, not
# EBADF.
#
# The model canonicalised the empty name to the mount root and predicted
# success.


def test_stat_of_an_empty_name_is_enoent():
    assert _with_path("", "stat", [_PATH, Arg.lit(0)]) == E_NOENT


def test_access_of_an_empty_name_is_enoent():
    assert _with_path("", "access", [_PATH, Arg.lit(0)]) == E_NOENT


def test_mkdirat_of_an_empty_name_is_enoent():
    assert _with_path("", "mkdirat",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0o755)]) == E_NOENT


def test_unlinkat_of_an_empty_name_is_enoent():
    assert _with_path("", "unlinkat",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0)]) == E_NOENT


def test_statx_of_an_empty_name_is_enoent():
    assert _with_path("", "statx",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0), Arg.lit(0),
                       Arg.lit(0)]) == E_NOENT


def test_an_empty_name_beats_a_bad_dirfd():
    # The name is empty, so there is nothing to resolve and the dirfd is
    # never consulted.
    assert _with_path("", "openat",
                      [Arg.lit(99), _PATH, Arg.lit(0), Arg.lit(0)]) == E_NOENT


def test_a_dot_is_not_an_empty_name():
    # "." is the current directory and the kernel opens it; "" is not.
    assert _with_path(".", "openat",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0), Arg.lit(0)]) \
        == E_OK


def test_at_empty_path_operates_on_the_descriptor():
    # The two calls that never resolve a name: with AT_EMPTY_PATH they
    # operate on the descriptor itself, and an empty name is not an error.
    #
    # Measured on Linux 5.15: fstatat(AT_FDCWD, "", AT_EMPTY_PATH) is 0,
    # and statx(AT_FDCWD, "", AT_EMPTY_PATH) is 0.
    assert _with_path("", "fstatat",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0),
                       Arg.lit(0x1000)], buf_arg=2) == E_OK
    assert _with_path("", "statx",
                      [Arg.lit(AT_FDCWD), _PATH, Arg.lit(0x1000), Arg.lit(0),
                       Arg.lit(0)], buf_arg=4) == E_OK
