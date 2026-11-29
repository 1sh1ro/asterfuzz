"""The reference-kernel module: the pieces that decide what Linux says.

`tools/reference_kernel.py` is where the differential's knowledge of Linux
lives: the syscall numbers, which argument of which call is a path, and
the two backends the replay can be run against.

The numbers matter more than they look. A program carries Asterinas'
syscall numbers, and the kernel it is replayed against numbers the same
calls differently -- and the LKL kernel numbers them the asm-generic way
*again*, so `openat` is 257 on x86-64 and 56 there. A call issued under
the wrong number does not fail loudly: it reaches a different call, and
the answer looks like a finding.

So the tables are pinned down here, along with the two translations that
depend on them: a call the kernel does not have under the program's name,
and a path that is not a path.
"""
import sys

sys.path.insert(0, ".")

from oracle import syscalls as S  # noqa: E402
from oracle.program import LONG, STRING, Arg, Program, Syscall, Variable  # noqa: E402
from tools.reference_kernel import (  # noqa: E402
    AT_FDCWD, LKL_ALIAS, LKL_NR, LINUX_NR, NR_TO_NAME, PATH_ARGS,
    SKIP_CALLS, XATTR_NAME_IDX, HostKernel, LklKernel, Replayer, errname)


def test_the_programs_numbers_are_asterinas_numbers():
    # The programs carry Asterinas' numbers, and the replay renumbers them
    # on the way out. If this table were the Linux one, the two would be
    # the same table and the renumbering would be a no-op that hid a
    # mistake.
    assert NR_TO_NAME[257] == "openat"
    assert NR_TO_NAME[1] == "write"
    assert NR_TO_NAME[262] == "fstatat"
    assert S.NR["openat"] == 257


def test_the_linux_numbers_are_the_x86_64_ones():
    assert LINUX_NR["openat"] == 257
    assert LINUX_NR["close"] == 3
    assert LINUX_NR["write"] == 1
    assert LINUX_NR["fstatat"] == 262


def test_the_lkl_numbers_are_the_asm_generic_ones():
    # LKL is the Linux kernel built as a library, and it numbers the
    # syscalls the asm-generic table says. `openat` is 56 there and 257 on
    # x86-64; `read` is 63 and 0. Using the x86-64 numbers against LKL
    # reaches a different call entirely -- 0 is `read` on x86-64 and
    # `restart_syscall` in the asm-generic table.
    assert LKL_NR["openat"] == 56
    assert LKL_NR["read"] == 63
    assert LKL_NR["write"] == 64
    assert LKL_NR["close"] == 57
    assert LKL_NR["fstatat"] == 79
    assert LKL_NR["fallocate"] == 47
    # The two tables really are different.
    assert LKL_NR["openat"] != LINUX_NR["openat"]
    assert LKL_NR["read"] != LINUX_NR["read"]


def test_every_call_the_programs_use_has_a_linux_number():
    # A call with no number is reported as skipped rather than issued
    # under the wrong one, which would be a wrong answer that looks like
    # a finding.
    for name in S.NR:
        assert name in LINUX_NR, name


def test_every_call_the_programs_use_is_reachable_in_lkl():
    # LKL is a 2.6-era kernel: some of the calls the programs use have no
    # number there. Those have to be either numbered or aliased onto a
    # call that exists, or the replay silently drops them.
    for name in S.NR:
        assert name in LKL_NR or name in LKL_ALIAS, name


def test_the_calls_lkl_folded_into_their_at_forms_are_aliased():
    # The asm-generic table has no plain `chown`: it was folded into
    # `fchownat`. Without the alias the call is issued under a number the
    # kernel does not know, and the answer is not an errno at all.
    assert LKL_ALIAS["chown"][0] == "fchownat"
    assert LKL_ALIAS["chmod"][0] == "fchmodat"
    assert LKL_ALIAS["mkdir"][0] == "mkdirat"
    assert LKL_ALIAS["unlink"][0] == "unlinkat"
    assert LKL_ALIAS["rmdir"][0] == "unlinkat"
    assert LKL_ALIAS["symlink"][0] == "symlinkat"
    assert LKL_ALIAS["link"][0] == "linkat"
    assert LKL_ALIAS["rename"][0] == "renameat"
    assert LKL_ALIAS["readlink"][0] == "readlinkat"
    assert LKL_ALIAS["stat"][0] == "fstatat"
    assert LKL_ALIAS["lstat"][0] == "fstatat"
    assert LKL_ALIAS["open"][0] == "openat"
    assert LKL_ALIAS["creat"][0] == "openat"


def test_the_aliases_rearrange_the_arguments():
    # A `chown(path, uid, gid)` becomes a `fchownat(AT_FDCWD, path, uid,
    # gid, 0)`, and a `stat(path, buf)` becomes a `fstatat(AT_FDCWD, path,
    # buf, 0)`. The order matters: the path and the buffer are in
    # different places in the two calls.
    name, rearrange = LKL_ALIAS["chown"]
    assert name == "fchownat"
    assert rearrange(["p", 1000, 0]) == [AT_FDCWD, "p", 1000, 0, 0]
    name, rearrange = LKL_ALIAS["stat"]
    assert rearrange(["p", "b"]) == [AT_FDCWD, "p", "b", 0]


def test_the_path_arguments_are_the_ones_the_kernel_resolves():
    # The kernel resolves the path in these arguments and nowhere else.
    # The xattr name is a name, not a path: rewriting it into the scratch
    # root would make the kernel look for a file that does not exist.
    assert PATH_ARGS["openat"] == (1,)
    assert PATH_ARGS["mkdirat"] == (1,)
    assert PATH_ARGS["renameat"] == (1, 3)
    assert PATH_ARGS["unlinkat"] == (1,)
    assert XATTR_NAME_IDX["setxattr"] == 1
    assert XATTR_NAME_IDX["getxattr"] == 1


def test_the_calls_that_would_block_are_skipped():
    # A call that waits for a peer would hang the replay forever.
    for name in ("read", "recvfrom", "accept", "pselect6", "ppoll",
                 "nanosleep", "wait4", "execve", "clone", "fork",
                 "socket", "connect"):
        assert name in SKIP_CALLS, name


def test_the_errno_names_are_linux_names():
    # `errno.errorcode` is the running platform's table, and it disagrees
    # with Linux: number 95 is EMULTIHOP on macOS and EOPNOTSUPP on
    # Linux. A finding reported as EMULTIHOP is a finding about macOS.
    assert errname(0) == "OK"
    assert errname(2) == "ENOENT"
    assert errname(9) == "EBADF"
    assert errname(13) == "EACCES"
    assert errname(95) == "EOPNOTSUPP"
    assert errname(9999) == "E9999"


def test_a_literal_argument_keeps_its_sign():
    # AT_FDCWD is -100. On the wire it is the unsigned two's complement,
    # and the kernel wants it signed: left unsigned it is a huge
    # descriptor number and the kernel answers EBADF for a path that is
    # fine.
    prog = Program(buffers=False)
    prog.variables = [Variable("v0", STRING, 3, b"f\x00")]
    prog.syscalls = [Syscall(257, "openat",
                             [Arg(value=(1 << 64) - 100),   # AT_FDCWD
                              Arg(index=0, is_variable=1),
                              Arg(value=0), Arg(value=0)],
                             ret_index=-1)]
    r = Replayer(prog, "/tmp", HostKernel())
    val, _ = r.resolve(prog.syscalls[0].args[0])
    assert val == -100


def test_a_variable_starts_with_the_value_the_wire_carried():
    # The guest's executor seeds its variable table from the program before
    # it issues anything. A path argument left unset would reach the kernel
    # as the integer 0 -- a null pointer -- and the kernel would answer
    # EFAULT for a path that is really there.
    prog = Program(buffers=False)
    prog.variables = [Variable("p", STRING, 5, b"a/b\x00"),
                      Variable("n", LONG, 8, b"\x07\x00\x00\x00\x00\x00\x00\x00")]
    prog.syscalls = [Syscall(195, "llistxattr",
                             [Arg(index=0, is_variable=1),
                              Arg(index=1, is_variable=1),
                              Arg(value=0)], ret_index=-1)]
    r = Replayer(prog, "/tmp", HostKernel())
    val, vtype = r.resolve(prog.syscalls[0].args[0])
    assert val == b"a/b\x00"
    assert vtype == STRING
    val, vtype = r.resolve(prog.syscalls[0].args[1])
    assert val == 7
    assert vtype == LONG


def test_the_host_kernel_takes_a_path_that_is_not_a_path():
    # The host kernel answers EFAULT for an address that is not one, so
    # the call can be replayed as it is.
    assert HostKernel().takes_a_bad_path() is True


def test_lkl_does_not_take_a_path_that_is_not_a_path():
    # LKL's kernel dereferences the address without checking it, and the
    # process dies with it. A crash is not an answer, so the call is not
    # replayed there.
    assert LklKernel.takes_a_bad_path(object()) is False
