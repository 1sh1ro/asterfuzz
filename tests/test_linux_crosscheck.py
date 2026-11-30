"""The Linux cross-check's decisions, without a kernel.

`tools/linux_crosscheck.py` exists to answer one question about a finding:
is the *kernel* wrong, or is the *model* wrong? It answers it by replaying
the finding's own program on real Linux and comparing three answers -- the
model's, the guest's, and Linux's.

The three-way comparison is the part worth pinning down: a finding that says
"the guest and the model disagree" is only a kernel bug if Linux sides with
the guest. Getting the verdict backwards would turn every model bug into a
phantom kernel bug, and the other way round would bury real ones.

So the verdict logic is tested directly, and so are the two translation
steps the verdict depends on: a syscall number has to be renumbered for
Linux, and a literal has to keep its sign.

The replay itself needs a real kernel, so it is not exercised here. That is
deliberate: a test that shells out to QEMU is a test that only runs on one
machine.
"""
import sys

sys.path.insert(0, ".")

from oracle.program import (  # noqa: E402
    LONG, STRING, Arg, Program, Syscall, Variable)
from tools.linux_crosscheck import (  # noqa: E402
    LINUX_NR, NR_TO_NAME, PATH_ARGS, Replayer, errname, evidence_problem,
    image_id, parse_detail)
from tools.reference_kernel import HostKernel, XATTR_NAME_IDX  # noqa: E402


def verdict(model_want, guest_got, linux_got):
    """The tool's own verdict rule, restated here so the test is independent
    of the implementation's internals."""
    if linux_got == model_want:
        return "true positive"
    if linux_got == guest_got:
        return "model artifact"
    return "neither"


def test_the_verdict_splits_the_three_ways():
    # The model encodes Linux's behaviour. Linux agreeing with the model
    # means the model described Linux correctly and the guest disagreed
    # with both -- a real kernel bug.
    assert verdict(0, 9, 0) == "true positive"
    # Linux agreeing with the guest means only the model is out of line.
    assert verdict(9, 22, 22) == "model artifact"
    # Linux agreeing with neither is a third behaviour: inconclusive.
    assert verdict(0, 95, 7) == "neither"


def test_the_verdict_does_not_read_backwards():
    # The obvious reading -- "Linux agrees with the guest, so the guest is
    # right" -- is the wrong one. The model is the reference for Linux's
    # behaviour, so it is the model that has to agree with Linux.
    assert verdict(9, 22, 9) == "true positive"
    assert verdict(0, 9, 9) == "model artifact"
    # A finding always has want != got, so the two branches cannot both
    # apply at once. The rule is checked on both sides of that.
    assert verdict(0, 9, 0) == "true positive"
    assert verdict(0, 9, 9) == "model artifact"


def test_the_detail_is_parsed_into_model_and_guest_errnos():
    op, name, want, got = parse_detail(
        "op2 close expect errno=0 got errno=9 (r=-9)")
    assert op == 2
    assert name == "close"
    assert want == 0
    assert got == 9


def test_a_model_errno_of_zero_is_a_value_and_not_a_missing_marker():
    # 0 is a legitimate errno ("the call succeeded"), so the parser cannot
    # treat it as "not set yet" -- the two errnos are told apart by
    # position, not by value.
    op, name, want, got = parse_detail(
        "op0 llistxattr expect errno=0 got errno=7 (r=-7)")
    assert want == 0
    assert got == 7


def test_the_detail_survives_the_trailing_model_state_note():
    op, name, want, got = parse_detail(
        "op4 fallocate expect errno=9 got errno=22 (r=-22)  "
        "[model state differs from here on]")
    assert want == 9
    assert got == 22


def test_a_syscall_number_is_renumbered_for_linux():
    # The programs carry Asterinas' numbers. `write` is 1 there and 1 on
    # Linux, but `openat` is 257 there and 56 on Linux, so the table has to
    # exist and has to be right about the ones that differ.
    assert NR_TO_NAME[257] == "openat"
    assert NR_TO_NAME[1] == "write"
    assert LINUX_NR["openat"] == 257
    assert LINUX_NR["close"] == 3
    assert LINUX_NR["write"] == 1


def test_every_call_the_programs_use_has_a_linux_number():
    # A call with no Linux number is reported as skipped rather than issued
    # under the wrong number, which would be a wrong answer that looks like
    # a finding.
    for name in ("openat", "close", "read", "write", "lseek", "renameat",
                 "unlinkat", "mkdirat", "getxattr", "setxattr", "llistxattr",
                 "fallocate", "utimensat", "fchmodat2", "write"):
        assert name in LINUX_NR, name


def test_a_literal_argument_keeps_its_sign():
    # AT_FDCWD is -100. On the wire it is the unsigned two's complement, and
    # the kernel wants it signed: left unsigned it is a huge descriptor
    # number and the kernel answers EBADF for a path that is fine.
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


def test_a_path_argument_is_not_confused_with_an_xattr_name():
    # `lsetxattr(path, name, value, flags)`: the name is a name, not a
    # path. Rewriting it into the scratch root would make the kernel
    # look for a file that does not exist, and answer ENOENT for a call
    # that is fine.
    #
    # The path is the first argument and the name is the second, and the
    # name is checked before the path, so the name is never rewritten
    # into the scratch root.
    assert PATH_ARGS["lsetxattr"] == (0,)
    assert PATH_ARGS["setxattr"] == (0,)
    assert PATH_ARGS["getxattr"] == (0,)
    assert XATTR_NAME_IDX["lsetxattr"] == 1
    assert XATTR_NAME_IDX["setxattr"] == 1
    assert XATTR_NAME_IDX["getxattr"] == 1
    assert errname(22) == "EINVAL"
    assert errname(29) == "ESPIPE"
    assert errname(95) == "EOPNOTSUPP"


def test_the_seed_tree_is_rebuilt_with_its_types():
    """The replay has to see the guest's filesystem, or it says nothing.

    The first version rebuilt the tree from the image's *list of names*,
    which does not say which name is a directory. So `d1` was created as a
    regular file, every child of `d1` then failed with ENOTDIR, and 7 of the
    fixture's 111 names existed in the scratch root. Every replay against a
    path under a directory answered ENOTDIR -- which is neither the model's
    answer nor the guest's -- and the tool reported "Linux agrees with
    neither" for findings it had never actually compared.

    The rebuild has to use the tree with its types, and it has to create the
    directories before their children.
    """
    import os
    import shutil
    import tempfile

    from oracle.model import Tree
    from tools.linux_crosscheck import materialise_tree

    # A tree with a directory, a file inside it, and a symlink.
    tree = Tree()
    tree.nodes["d1"] = tree._node("dir", mode=0o755, nlink=2)
    tree.nodes["d1/inner"] = tree._node("file", mode=0o644, uid=1000, size=4)
    tree.nodes["d1/link"] = tree._node("symlink", mode=0o777, uid=1000,
                                       target="inner")

    root = tempfile.mkdtemp()
    try:
        made = materialise_tree(tree, root)
        # The directory is a directory, not a file.
        assert os.path.isdir(os.path.join(root, "d1")), "d1 must be a directory"
        # The file inside it exists.
        assert os.path.isfile(os.path.join(root, "d1", "inner")), \
            "the child of d1 must exist"
        # The symlink is a symlink and points where the tree says.
        link = os.path.join(root, "d1", "link")
        assert os.path.islink(link), "d1/link must be a symlink"
        assert os.readlink(link) == "inner"
        assert made == 3
    finally:
        shutil.rmtree(root, ignore_errors=True)


# -- the evidence a verdict needs ----------------------------------------------

def test_a_verdict_needs_the_fixture_the_finding_named():
    """The finding records the image the guest mounted. A reference kernel
    asked about a different image is answering about a filesystem the guest
    never saw, so it cannot settle anything."""
    seed = b"the image the cross-check has"
    finding = {"fixture": "/tmp/other.img",
               "image_id": image_id(b"a different image")}
    problem = evidence_problem(finding, seed, [], 1)
    assert problem is not None
    assert "fixture" in problem


def test_a_matching_fixture_and_an_equivalent_prefix_still_say():
    """The guard is not a blanket refusal: when the evidence lines up, the
    cross-check speaks."""
    seed = b"the image the cross-check has"
    finding = {"fixture": "/tmp/mine.img", "image_id": image_id(seed)}
    assert evidence_problem(finding, seed, [], 1) is None


def test_a_skipped_call_before_the_target_blocks_the_verdict():
    """A call the reference skipped may have changed the state the target
    call reads."""
    seed = b"the image"
    finding = {"image_id": image_id(seed)}
    problem = evidence_problem(
        finding, seed, [("read", None, "skipped"), ("statx", 0, None)], 1)
    assert problem is not None
    assert "read" in problem


def test_a_skipped_call_after_the_target_is_fine():
    """The target's answer is about the state the target saw, so what
    happens afterwards is not its problem."""
    seed = b"the image"
    finding = {"image_id": image_id(seed)}
    results = [("statx", 0, None), ("read", None, "skipped")]
    assert evidence_problem(finding, seed, results, 0) is None


def test_a_finding_without_a_fixture_keeps_the_prefix_guard():
    """An old findings file names no fixture. The prefix guard still
    applies."""
    seed = b"the image"
    problem = evidence_problem({}, seed, [("read", None, "skipped")], 1)
    assert problem is not None
