"""A repeated finding collapses instead of aborting the campaign.

`oracle.check()` used to assert that no two findings shared a dedup key.
That made a duplicate a fatal error, and duplicates are a legitimate
outcome: two identical calls in one program reach the same code with the
same arguments, so they produce the same `name:want:got` key.  The L2 rule
that stops after a state-moving divergence does not fire for a pure reader,
so a program that calls `readv` twice on the same descriptor reports the
same divergence twice.

The assertion turned that into a crash that took the campaign with it:

    AssertionError: duplicate finding: readv:0:9    (round 5 of 11)

The fix keeps the FIRST occurrence -- its detail names the earliest op that
hit it, which is the one to reproduce -- and counts the rest in
"occurrences".
"""
import random

from oracle import config, fs as fs_mod, model, oracle
from oracle.program import Arg, Syscall
from oracle.syscalls import SYSCALLS
from runner.generator import Generator


def _replay_for(prog):
    drv = fs_mod.get("ext2")
    config.use_fs("ext2")
    seed = drv.make_seed(config.SEED_IMAGE)
    return model.replay(prog, base=drv.tree(bytes(seed)))


def _two_identical_readvs():
    drv = fs_mod.get("ext2")
    config.use_fs("ext2")
    seed = drv.make_seed(config.SEED_IMAGE)
    kinds = drv.image_kinds(seed)
    prog = Generator(random.Random(1), base_paths=sorted(kinds),
                     base_kinds=kinds).generate()
    nr = SYSCALLS["readv"].nr
    prog.syscalls = [
        Syscall(nr, "readv", [Arg.var(0), Arg.var(1), Arg.lit(1)],
                ret_index=-1),
        Syscall(nr, "readv", [Arg.var(0), Arg.var(1), Arg.lit(1)],
                ret_index=-1),
    ]
    return prog


def test_two_identical_divergences_do_not_abort_the_check():
    prog = _two_identical_readvs()
    replay = _replay_for(prog)
    console = (
        "[SXBOOT]\n"
        "[SX 0] readv r=-9 e=9\n"
        "[SX 1] readv r=-9 e=9\n"
        "[FDONE]\n"
    )
    verdict = oracle.check(console, prog, replay, strict_image=True, dur=1.0,
                           timeout_s=150, timed_out=False,
                           base_image=b"", post_image=b"")
    findings = verdict["findings"]
    keys = [f["dedup"] for f in findings]
    assert len(keys) == len(set(keys)), f"duplicate keys survived: {keys}"


def test_the_merged_finding_counts_its_occurrences():
    prog = _two_identical_readvs()
    replay = _replay_for(prog)
    console = (
        "[SXBOOT]\n"
        "[SX 0] readv r=-9 e=9\n"
        "[SX 1] readv r=-9 e=9\n"
        "[FDONE]\n"
    )
    verdict = oracle.check(console, prog, replay, strict_image=True, dur=1.0,
                           timeout_s=150, timed_out=False,
                           base_image=b"", post_image=b"")
    readv = [f for f in verdict["findings"] if f["dedup"].startswith("readv:")]
    assert readv, f"no readv finding in {verdict['findings']}"
    assert readv[0].get("occurrences", 1) == 2


def test_the_merged_finding_keeps_the_earliest_op():
    """The detail names the earliest op that hit it -- the one to reproduce."""
    prog = _two_identical_readvs()
    replay = _replay_for(prog)
    console = (
        "[SXBOOT]\n"
        "[SX 0] readv r=-9 e=9\n"
        "[SX 1] readv r=-9 e=9\n"
        "[FDONE]\n"
    )
    verdict = oracle.check(console, prog, replay, strict_image=True, dur=1.0,
                           timeout_s=150, timed_out=False,
                           base_image=b"", post_image=b"")
    readv = [f for f in verdict["findings"] if f["dedup"].startswith("readv:")]
    assert "op0" in readv[0]["detail"]
