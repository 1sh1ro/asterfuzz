"""A verdict must not crash on two identical divergences in one program.

This is a regression test for a defect that ended a two-hour campaign at
round 12:

    AssertionError: duplicate finding: sendfile:0:14

`oracle.check` asserted that every finding's dedup key is unique within one
verdict. That is the right *intent* -- a duplicated reporting block once
inflated every count -- but the wrong enforcement: a program that calls the
same syscall twice with the same arguments reaches the same code twice and
produces the same `name:want:got` key. That is one bug seen twice, not a
wiring mistake, and aborting on it loses the whole run.

The fix merges duplicates and counts them in `occurrences`, keeping the first
occurrence's detail (it names the earliest op, which is the one to reproduce).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import oracle  # noqa: E402
from oracle.model import SysReplay, Tree  # noqa: E402
from oracle.program import Arg, Program, Syscall  # noqa: E402


def _console_with_divergence(n_ops):
    """A console whose every `sendfile` row reports the same wrong errno.

    L2 only runs under strict_image (a pristine fixture), and it compares the
    kernel's errno against the model's prediction per op. Two identical calls
    therefore produce two identical `sendfile:<want>:<got>` keys -- the
    condition the campaign crashed on.

    `sendfile` on a descriptor the model believes is a directory predicts
    EISDIR (21); the console says EINVAL (22).
    """
    rows = ["[SXBOOT]", "[SXBEGIN] n=%d" % (n_ops + 1)]
    rows.append("[SX 0] openat r=3 e=0")
    for i in range(1, n_ops + 1):
        rows.append(f"[SX {i}] sendfile r=-22 e=22")
    rows.append("[SXEND]")
    return "\n".join(rows) + "\n"


def _program_with_repeated_sendfile(n):
    """openat(d1) then n identical sendfile calls on the same descriptor.

    `d1` is a directory in the model's tree, so each sendfile predicts EISDIR
    while the console reports EINVAL -- the same divergence, n times.
    """
    p = Program()
    pv = p.new_path_str("d1")
    fd = p.new_long(0)
    p.syscalls.append(Syscall(257, "openat",
                              [Arg.lit(-100), Arg.var(pv), Arg.lit(0),
                               Arg.lit(0)], ret_index=fd))
    for _ in range(n):
        p.syscalls.append(Syscall(40, "sendfile",
                                  [Arg.var(fd), Arg.var(fd),
                                   Arg.lit(0), Arg.lit(0)], ret_index=-1))
    return p


def test_repeated_divergence_is_merged_not_fatal():
    """Two identical L2 divergences must collapse into one finding."""
    prog = _program_with_repeated_sendfile(2)
    rep = SysReplay(prog, Tree()).replay()
    con = _console_with_divergence(2)

    # The call this test exists for: it used to raise AssertionError.
    res = oracle.check(con, prog, rep, strict_image=True, timed_out=False)

    dedups = [f["dedup"] for f in res["findings"]]
    assert len(dedups) == len(set(dedups)), "dedup keys must still be unique"
    repeated = [f for f in res["findings"] if f.get("occurrences", 1) > 1]
    assert repeated, "the repeat must be recorded, not silently dropped"
    assert repeated[0]["occurrences"] == 2


def test_a_single_divergence_has_no_occurrences_field():
    """Nothing changes for the ordinary case: no merge, no extra field."""
    prog = _program_with_repeated_sendfile(1)
    rep = SysReplay(prog, Tree()).replay()
    con = _console_with_divergence(1)

    res = oracle.check(con, prog, rep, strict_image=True, timed_out=False)
    assert res["findings"], "one divergence is still one finding"
    assert all("occurrences" not in f for f in res["findings"])
