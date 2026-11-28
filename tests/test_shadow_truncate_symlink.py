"""The shadow replay follows a final symlink in truncate(path, length).

Linux: truncate(2) follows a final symlink.  The fuzzer's round-20 program
contains truncate(path="d1/link", length=3437) and d1/link is a symlink to
"../f1", so the kernel truncated /f1 -- debugfs confirms /f1 grew from 16 to
3437 in the post image.

oracle/model/shadow.py's truncate handler looked the name up directly, so it
recorded the size on the symlink node and left /f1 at 16.  The L3 integrity
check compares the shadow's tree against the guest's listing, so it
reported "size /f1: 3437 != 16" -- a mismatch the kernel never made.

The shadow already had a _follow helper for exactly this hazard ("A write
through a descriptor opened on a symlink lands on the target; recording it
against the link leaves the target's size stale and L3 reports a mismatch
the kernel never made"); the path-taking calls were not given the same
treatment.
"""
import random

from oracle import config, fs as fs_mod
from oracle.model.image import tree_from_image
from oracle.model.shadow import ShadowReplay
from oracle.program import Arg, Program, Syscall
from oracle.syscalls import SYSCALLS
from runner.generator import Generator


def _seed_tree():
    drv = fs_mod.get("ext2")
    config.use_fs("ext2")
    seed = drv.make_seed(config.SEED_IMAGE)
    kinds = drv.image_kinds(seed)
    rng = random.Random(1)
    g = Generator(rng, base_paths=sorted(kinds), base_kinds=kinds)
    g.generate()
    return tree_from_image(seed)


def test_truncate_through_a_symlink_grows_the_target():
    base = _seed_tree()
    link = base.nodes["d1/link"]
    assert link["type"] == "symlink" and link["target"] == "../f1"
    assert base.nodes["f1"]["size"] == 16

    p = Program()
    pv = p.new_str("d1/link")
    p.syscalls = [Syscall(SYSCALLS["truncate"].nr, "truncate",
                          [Arg.var(pv), Arg.lit(3437)], ret_index=-1)]

    sh = ShadowReplay(p, base)
    assert sh.op(p.syscalls[0], 0, 0) is True

    # The target grew; the link itself did not.
    assert sh.t.nodes["f1"]["size"] == 3437
    assert sh.t.nodes["d1/link"]["size"] == base.nodes["d1/link"]["size"]
