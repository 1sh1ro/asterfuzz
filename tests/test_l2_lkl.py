"""Tests for parallel LKL L2 errno comparison in the live oracle path."""
import json
import os
import subprocess
import sys
from pathlib import Path

from oracle import oracle as OR
from oracle.checks.l2_errno import ErrnoMatrixOracle, find_lkl_divergence
from oracle.program import Arg, Program, Syscall, serialize
from oracle.roundctx import Round
from oracle.syscalls import SYSCALLS


def _prog(names):
    p = Program(buffers=False)
    for name in names:
        p.syscalls.append(Syscall(SYSCALLS[name].nr, name, [Arg(value=0)]))
    return p

def test_lkl_l2_reports_divergence_and_stops_after_mutating_desync():
    prog = _prog(["openat", "mkdirat", "unlinkat"])
    trace = [
        {"name": "openat", "ret": -2, "errno": 2},
        {"name": "mkdirat", "ret": 0, "errno": 0},
        {"name": "unlinkat", "ret": 0, "errno": 0},
    ]
    lkl_trace = [
        ["openat", 2, None],
        ["mkdirat", 13, None],
        ["unlinkat", 2, None],
    ]
    r = Round("", prog, None, strict_image=False, base_image=None,
              post_image=None, crash_state=None, hung=False, crashed=False,
              stop_at=-1, trace=trace, dur=1.0, timeout_s=60,
              lkl_trace=lkl_trace)
    assert ErrnoMatrixOracle().applies(r)
    findings = find_lkl_divergence(r)
    assert len(findings) == 1
    assert findings[0]["dedup"] == "mkdirat:13:0"
    assert "[lkl state differs from here on]" in findings[0]["detail"]


def test_lkl_l2_stops_after_skipped_mutating_op_but_continues_after_readonly_skip():
    prog = _prog(["stat", "openat", "write", "openat"])
    trace = [
        {"name": "stat", "ret": 0, "errno": 0},
        {"name": "openat", "ret": -2, "errno": 2},
        {"name": "write", "ret": 4, "errno": 0},
        {"name": "openat", "ret": -13, "errno": 13},
    ]
    lkl_trace = [
        ["stat", None, "skipped"],
        ["openat", 13, None],
        ["write", None, "skipped"],
        ["openat", 2, None],
    ]
    r = Round("", prog, None, strict_image=False, base_image=None,
              post_image=None, crash_state=None, hung=False, crashed=False,
              stop_at=-1, trace=trace, dur=1.0, timeout_s=60,
              lkl_trace=lkl_trace)
    findings = find_lkl_divergence(r)
    # op0 stat is read-only skip -> op1 openat still compared and reported.
    # op2 write is mutating skip -> op3 openat is not compared.
    assert [f["dedup"] for f in findings] == ["openat:13:2"]


def test_oracle_check_uses_lkl_trace_over_model():
    prog = _prog(["openat"])
    console = "[SXBEGIN] n=1\n[SX 0] openat r=-2 e=2\n[SXEND]\n"
    res = OR.check(console, prog, None, strict_image=False,
                   lkl_trace=[["openat", 13, None]])
    l2 = [f for f in res["findings"] if f["layer"] == "L2"]
    assert len(l2) == 1
    assert l2[0]["dedup"] == "openat:13:2"


def test_oracle_bridge_accepts_lkl_trace_file(tmp_path):
    """The bridge judges from the LKL trace with no seed image on the host.

    The engine named no image, so the bridge would fall back to the seed in
    `config.WORKDIR`. That seed is a development-host convenience; CI and a
    fresh checkout do not have it, and reading it unconditionally failed the
    whole call there. Pin the work directory to an empty one so this runs
    without a seed on every machine, and the L2 verdict comes from LKL.
    """
    prog = _prog(["openat"])
    prog_path = tmp_path / "p.prog"
    prog_path.write_bytes(serialize(prog))
    con_path = tmp_path / "p.console"
    con_path.write_text("[SXBEGIN] n=1\n[SX 0] openat r=-2 e=2\n[SXEND]\n")
    lkl_path = tmp_path / "p.lkl.json"
    lkl_path.write_text(json.dumps([["openat", 13, None]]))

    # No seed_ext2.img here on purpose: see the docstring.
    repo = Path(__file__).resolve().parent.parent
    env = dict(os.environ, ASTERFUZZ_WORKDIR=str(tmp_path / "no-seed"))
    out = subprocess.check_output(
        [sys.executable, str(repo / "engine" / "oracle_bridge.py"),
         str(prog_path), str(con_path), "0", "1.0", "", "1", "", str(lkl_path)],
        text=True, env=env,
    )
    payload = json.loads(out)
    assert payload["version"] == 1
    l2 = [f for f in payload["findings"] if f["layer"] == "L2"]
    assert len(l2) == 1
    assert l2[0]["dedup"] == "openat:13:2"
