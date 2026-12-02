"""The L3 privilege check: both escalation directions, from the two ends only.

The rule under test reads the guest's two md5 walks and the fixture's owner
uids -- no per-op timeline, no descriptor table for the decision. These tests
pin the four answers it must give:

  vertical    a plain uid changed a file with no privileged subject in the round
  horizontal  a sibling uid changed another subject's file while root was around
  exempt      the owner wrote their own file
  exempt      root wrote anything, having actually written something
"""
import hashlib
import importlib.util
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle import oracle                                     # noqa: E402
from oracle.model import SysReplay, Tree                       # noqa: E402
from oracle.program import LONG, Arg, Program, Syscall         # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "_tpv", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "test_priv_invariant.py"))
_tpv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tpv)

AT_FDCWD = _tpv.AT_FDCWD
make_image = _tpv.make_image
console_with = _tpv.console_with


def md5(b):
    return hashlib.md5(b).hexdigest()


def _prog(uids, rel="victim", write=True, trunc=True):
    """setresuid for each uid in order, then an open and (optionally) a write.

    `trunc` is whether the open carries O_TRUNC. It has to be a parameter
    because an open with O_TRUNC *is* a byte-changing call: it empties the
    file as it opens it. A program whose only op is such an open has not
    "written nothing", and the privilege check is right to treat its
    change as explained by the program.
    """
    p = Program(buffers=False)
    pv = p.new_var("p", 2, len(rel) + 1)
    p.variables[pv].value = rel.encode() + b"\x00"
    fd = p.new_var("fd", LONG)
    for u in uids:
        i = p.new_var(f"u{u}", LONG)
        p.variables[i].value = u.to_bytes(8, "little")
        p.syscalls.append(Syscall(117, "setresuid", [Arg.var(i)] * 3,
                                  ret_index=-1))
    flags = 0o1101 if trunc else 0o101
    p.syscalls.append(Syscall(257, "openat",
                              [Arg.lit(AT_FDCWD), Arg.var(pv), Arg.lit(flags),
                               Arg.lit(0o644)], ret_index=fd))
    if write:
        p.syscalls.append(Syscall(1, "write",
                                  [Arg.var(fd), Arg.var(pv), Arg.lit(8)],
                                  ret_index=-1))
    return p


def _findings(prog, post):
    pre = {"/victim": md5(b"victim-original-")}
    img = make_image({"victim": (1001, b"victim-original-")})
    con = console_with(pre, post, prog=prog)
    rep = SysReplay(prog, Tree()).replay()
    res = oracle.check(con, prog, rep, strict_image=True,
                       base_image=img, post_image=img)
    return [f for f in res["findings"] if f["kind"] == "priv-escalation"]


def test_vertical_escalation_is_reported():
    """A plain uid changed a file; root was never in the round."""
    f = _findings(_prog([999]), {"/victim": md5(b"stolen-by-999!!")})
    assert f and "vertical" in f[0]["detail"]
    assert "uid 1001" in f[0]["detail"]


def test_horizontal_escalation_is_reported():
    """Root was in the round, but a sibling uid changed the file."""
    f = _findings(_prog([0, 999]), {"/victim": md5(b"stolen-by-999!!")})
    assert f and "horizontal" in f[0]["detail"]


def test_the_owner_may_write_their_own_file():
    f = _findings(_prog([1001]), {"/victim": md5(b"owner-wrote-here")})
    assert f == []


def test_root_may_write_anything_it_wrote():
    f = _findings(_prog([0]), {"/victim": md5(b"root-wrote-here-")})
    assert f == []


def test_an_unchanged_file_is_not_a_finding():
    f = _findings(_prog([999]), {"/victim": md5(b"victim-original-")})
    assert f == []


def test_a_program_that_wrote_nothing_cannot_explain_a_change():
    """The empty-program case: nothing it issued wrote bytes, so a file that
    changed changed from outside the program whatever uid it ran as.

    The open must not carry O_TRUNC: an open with O_TRUNC empties the file
    as it opens it, which *is* a byte-changing call, and the check is right
    to read the change as the program's own.
    """
    f = _findings(_prog([], write=False, trunc=False),
                  {"/victim": md5(b"changed-by-someone")})
    assert f, "a file changed under a program that wrote nothing must be reported"


def test_a_truncating_open_explains_the_change_it_made():
    """The mirror of the case above.

    An open with O_TRUNC empties the file, so the round's change is the
    program's own and there is nothing to escalate.
    """
    f = _findings(_prog([], write=False, trunc=True),
                  {"/victim": md5(b"changed-by-someone")})
    assert f == []


def test_dropping_from_root_still_counts_as_unprivileged():
    """Root at the start, uid 999 at the end: the write had no privilege.

    Both ends leave the same bytes, so the ending uid is what decides -- and a
    rule that only looked at "was root ever in the round" would excuse this.
    """
    f = _findings(_prog([0, 999]), {"/victim": md5(b"stolen-by-999!!")})
    assert f, "a program that ends unprivileged must not be excused by its start"
