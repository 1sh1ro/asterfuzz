"""Every syscall the generator can emit must be judgeable by the model.

The oracle's rule is that an op the model has no handler for is not judged.
That rule is right -- a model that guesses is worse than one that abstains --
but it has a failure mode: a *missing* handler is indistinguishable from
correct abstention in the output, so coverage silently rots.  `renameat`,
`chown`, `lchown` and `fchmodat2` were all in the kernel's dispatch table, all
reachable from a generated program, and all unmodelled; the canary cases that
used them reported "no model" and were skipped, which read as coverage.

So this file is a coverage canary of its own: it walks the syscall registry
and asserts each name has a handler, then pins the semantics of the ones that
were missing.
"""
import pytest

from oracle import syscalls as S
from oracle.model import (SysReplay, Tree, E_INVAL, E_OK, E_NOENT, E_PERM)
from oracle.program import Program, Arg, Syscall

AT_FDCWD = (1 << 64) - 100


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=3)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    t.nodes["d1/a_ro"] = t._node("file", mode=0o444, uid=1000, size=100)
    # A relative target is read from the directory that holds the link, which
    # is what the kernel does and what the tree stores: the image loader
    # keeps the inode's inline target verbatim. A link at d1/lnk pointing at
    # "a_rw" names d1/a_rw.
    t.nodes["d1/lnk"] = t._node("symlink", uid=1000, target="a_rw")
    return t


class P(str):
    """A marker for "mint a STRING variable holding this path"."""
    pass


def _build(name, args, tree=None, ids=None):
    """One syscall in its own program, replayed against `tree`.

    `Program()` reserves variables 0 and 1 for its scratch buffers, so a path
    index minted on one instance points at a buffer on another; minting here,
    after the program exists, is the only ordering that works.

    `tree` is handed to the replay *directly* rather than as a base to copy.
    SysReplay copies its base -- correctly, since a replay must not mutate the
    caller's view -- which means a test asserting on the filesystem afterwards
    has to read the replay's own tree, not the one it passed in.
    """
    p = Program()
    real = []
    for a in args:
        if isinstance(a, P):
            real.append(Arg.var(p.new_str(str(a))))
        else:
            real.append(Arg.lit(a))
    p.syscalls = [Syscall(S.NR[name], name, real)]
    r = SysReplay(p)
    r.t = tree if tree is not None else _tree()
    if ids is not None:
        r.ids = ids
        r.uid = ids[1]
    return p, r, r.replay()


# --------------------------------------------------------------------------

def test_every_known_syscall_has_a_model_handler():
    # `hasattr`, not `__dict__`: the handlers live in the per-family mixins
    # the replayer is assembled from, and the dispatcher itself is a getattr.
    missing = [n for n in sorted(S.SYSCALLS)
               if not hasattr(SysReplay, "sc_" + n)]
    assert not missing, ("syscalls the model cannot judge: %s -- each one is "
                         "an op the oracle will silently skip" % missing)


@pytest.mark.parametrize("name,args", [
    ("renameat", [AT_FDCWD, P("d1/a_rw"), AT_FDCWD, P("d1/a_ro")]),
    ("fchmodat2", [AT_FDCWD, P("d1/a_rw"), 0o640, 0]),
    ("chown", [P("d1/a_rw"), 1001, 1001]),
    ("lchown", [P("d1/a_rw"), 1001, 1001]),
])
def test_newly_modelled_aliases_are_not_no_model(name, args):
    _, _, r = _build(name, args)
    assert not r.notes, "%s still unmodelled: %s" % (name, r.notes)
    assert r.enabled == [True], "%s is still not judged" % name



def test_the_entry_mount_is_modelled():
    """The engine's programs start with a mount, and the bridge replays
    them against the model. An unmodelled mount would be silently skipped,
    and every op after it would be judged against a state the model never
    established."""
    p = Program()
    src = p.new_str("/dev/vda")
    tgt = p.new_str("/mnt")
    fstype = p.new_str("ext2")
    p.syscalls.append(Syscall(165, "mount",
                              # flags 0: a plain mount. 0x9FF is the mask
                              # of accepted bits, not an accepted word --
                              # bit 5 is MS_REMOUNT, and the program's mount
                              # is the first one, so the guest answers
                              # EINVAL for it (measured).
                              [Arg.var(src), Arg.var(tgt), Arg.var(fstype),
                               Arg.lit(0), Arg.lit(0)], -1))
    r = SysReplay(p)
    rep = r.replay()
    assert not rep.notes, rep.notes
    assert rep.enabled == [True], "the mount is not judged"
    assert rep.expects == [E_OK], rep.expects


def test_the_entry_mount_rejects_a_flag_the_kernel_does_not_take():
    p = Program()
    src = p.new_str("/dev/vda")
    tgt = p.new_str("/mnt")
    fstype = p.new_str("ext2")
    # 0x200000 is not an MS_* switch.
    p.syscalls.append(Syscall(165, "mount",
                              [Arg.var(src), Arg.var(tgt), Arg.var(fstype),
                               Arg.lit(0x9FF | 0x200000), Arg.lit(0)], -1))
    r = SysReplay(p)
    rep = r.replay()
    assert rep.expects == [E_INVAL], rep.expects


def test_renameat_matches_renameat2_with_no_flags():
    _, _, a = _build("renameat2", [AT_FDCWD, P("d1/a_rw"), AT_FDCWD,
                                P("d1/a_ro"), 0])
    _, _, b = _build("renameat", [AT_FDCWD, P("d1/a_rw"), AT_FDCWD, P("d1/a_ro")])
    assert a.expects == b.expects


def test_renameat_onto_itself_is_a_successful_no_op():
    """rename(x, x) succeeds and changes nothing -- POSIX, and Linux."""
    _, _, r = _build("renameat", [AT_FDCWD, P("d1/a_rw"), AT_FDCWD, P("d1/a_rw")])
    assert r.expects == [E_OK]


def test_renameat_missing_source_is_enoent():
    _, _, r = _build("renameat", [AT_FDCWD, P("d1/nope"), AT_FDCWD, P("d1/a_rw")])
    assert r.expects == [E_NOENT]


def test_chown_as_root_succeeds_and_moves_the_owner():
    _, rp, r = _build("chown", [P("d1/a_rw"), 1001, 1001], tree=_tree())
    assert r.expects == [E_OK]
    assert rp.t.nodes["d1/a_rw"]["uid"] == 1001


def test_chown_as_a_non_root_is_eperm():
    """chown to another uid needs privilege; this is the classic role bug."""
    _, _, r = _build("chown", [P("d1/a_rw"), 1001, 1001], ids=(1000, 1000, 1000))
    assert r.expects == [E_PERM]


def test_chown_missing_file_is_enoent():
    _, _, r = _build("chown", [P("d1/nope"), 0, 0])
    assert r.expects == [E_NOENT]


def test_fchmodat2_follows_a_symlink_by_default():
    _, rp, r = _build("fchmodat2", [AT_FDCWD, P("d1/lnk"), 0o640, 0])
    assert r.expects == [E_OK]
    assert rp.t.nodes["d1/a_rw"]["mode"] == 0o640


def test_fchmodat2_nofollow_does_not_reach_the_target():
    _, rp, r = _build("fchmodat2", [AT_FDCWD, P("d1/lnk"), 0o640, 0x100])
    assert r.expects == [E_OK]
    assert rp.t.nodes["d1/a_rw"]["mode"] == 0o644, "reached through the link"


def test_lchown_does_not_follow_the_link():
    """lchown changes the link's owner; chown changes its target's."""
    _, rp, r = _build("lchown", [P("d1/lnk"), 1001, 1001])
    assert r.expects == [E_OK]
    assert rp.t.nodes["d1/lnk"]["uid"] == 1001
    assert rp.t.nodes["d1/a_rw"]["uid"] == 1000


def test_chown_does_follow_the_link():
    _, rp, r = _build("chown", [P("d1/lnk"), 1001, 1001])
    assert r.expects == [E_OK]
    assert rp.t.nodes["d1/a_rw"]["uid"] == 1001
    assert rp.t.nodes["d1/lnk"]["uid"] == 1000
