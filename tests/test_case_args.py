"""Every case must hand the guest the arguments the kernel will read.

`ci/kernel_syscalls.json` is the kernel's own dispatch table, read off
`kernel/core/src/syscall/arch/x86.rs`: syscall number, handler, and how many
arguments that handler takes.  A case that passes fewer is leaving the guest
to read whatever was in the register, which is how c14 and c15 ended up
running renameat2 with a garbage flags word.  A case that passes a dirfd to a
syscall whose first argument is the path is worse: the guest reads the
pointer -100 and answers EFAULT, and because the model makes the same
mistake the case reports "clean" without having checked anything.

Four cases were broken this way when this test was written: c05, c07, c16
and c22, plus c14 and c15 running short an argument.
"""
import json
from pathlib import Path

from oracle import syscalls as S
from oracle.program import deserialize

ROOT = Path(__file__).resolve().parent.parent
TABLE = json.loads((ROOT / "ci" / "kernel_syscalls.json").read_text())
BY_NAME = {v[1]: v[0] for v in TABLE.values()}      # sys_xxx -> number
NARGS = {v[1].replace("sys_", ""): v[2] for v in TABLE.values()}


def _program_cases():
    manifest = json.loads((ROOT / "canary" / "manifest.json").read_text())
    cases = manifest["cases"] if isinstance(manifest, dict) else manifest
    for rec in cases:
        if rec["kind"] == "program":
            yield rec


def _calls():
    for rec in _program_cases():
        prog = deserialize((ROOT / "canary" / "cases" /
                            (rec["id"] + ".prog")).read_bytes())
        for sc in prog.syscalls:
            yield rec["id"], sc


def test_the_kernel_table_was_read_not_guessed():
    assert len(TABLE) > 200
    assert TABLE["CHOWN"] == [92, "chown", 3]
    # The four xattr counts are the ones this whole file exists to protect.
    assert NARGS["setxattr"] == 5 and NARGS["getxattr"] == 4
    assert NARGS["listxattr"] == 3 and NARGS["removexattr"] == 2


def test_every_call_in_every_case_is_a_known_syscall():
    """An unknown name came back from the wire as "syscall<n>", which the
    oracle skips as unmodelled -- a case that silently checks nothing."""
    unknown = sorted({(cid, sc.name) for cid, sc in _calls()
                      if sc.name not in S.SYSCALLS})
    assert unknown == [], unknown


def test_every_case_passes_exactly_the_arguments_the_kernel_reads():
    wrong = []
    for cid, sc in _calls():
        want = NARGS.get(sc.name)
        if want is not None and len(sc.args) != want:
            wrong.append("%s %s: passed %d, kernel reads %d"
                         % (cid, sc.name, len(sc.args), want))
    assert wrong == [], wrong


def test_no_case_hands_a_literal_dirfd_to_a_syscall_without_one():
    """The failure that reported clean: AT_FDCWD in a path slot is EFAULT,
    and the model predicts EFAULT too, so the two agree on nothing."""
    takes_dirfd = {"openat", "mkdirat", "unlinkat", "fchmodat", "fchmodat2",
                   "utimensat", "renameat", "renameat2", "linkat", "statx",
                   "faccessat2", "mknodat", "newfstatat"}
    from oracle.model import AT_FDCWD
    bad = []
    for cid, sc in _calls():
        if sc.name in takes_dirfd or not sc.args:
            continue
        first = sc.args[0]
        if not first.is_variable and first.value == AT_FDCWD:
            bad.append("%s %s" % (cid, sc.name))
    assert bad == [], bad