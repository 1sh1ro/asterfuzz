"""The privilege rule for setresuid/setresgid, from the measured Linux table.

The model decided "may this process set the ids arbitrarily?" with one rule
for both calls: *any* of the relevant triple is 0.  For setresgid the
relevant triple was the GIDS, which is wrong -- the capability that grants
the privilege (CAP_SETGID) follows the effective UID.  For both calls, a
saved or real id that is still 0 does not grant it either: the process has
already dropped the capability.

Measured on Linux, one case per process, asking for an id the process does
not hold (2000), so success means the process was privileged:

    uid(0,0,0)          gid(0,0,0)          -> setresuid 0, setresgid 0
    uid(1000,0,1000)    gid(1000,1000,1000) -> setresuid 0, setresgid 0
    uid(0,0,0)          gid(1000,1000,1000) -> setresuid 0, setresgid 0
    uid(1000,1000,1000) gid(0,0,0)          -> EPERM, EPERM
    uid(0,1000,1000)    gid(1000,1000,1000) -> EPERM, EPERM
    uid(1000,1000,0)    gid(1000,1000,1000) -> EPERM, EPERM
    uid(1000,1000,1000) gid(1000,1000,0)    -> EPERM, EPERM

The old rule called the four EPERM rows privileged, and each of those rows
then diverged from the kernel and was reported as a defect.
"""
from oracle import syscalls as S
from oracle.model import SysReplay, E_OK, E_PERM
from oracle.program import Arg, Program, Syscall

# (uid triple, gid triple, which call, request, the measured Linux answer)
CASES = [
    # privileged: euid == 0, may set anything
    ((0, 0, 0), (0, 0, 0), "uid", (2000, 2000, 2000), E_OK),
    ((0, 0, 0), (0, 0, 0), "gid", (2000, 2000, 2000), E_OK),
    ((1000, 0, 1000), (1000, 1000, 1000), "uid", (2000, 2000, 2000), E_OK),
    ((1000, 0, 1000), (1000, 1000, 1000), "gid", (2000, 2000, 2000), E_OK),
    ((0, 0, 0), (1000, 1000, 1000), "uid", (2000, 2000, 2000), E_OK),
    ((0, 0, 0), (1000, 1000, 1000), "gid", (2000, 2000, 2000), E_OK),
    # unprivileged: a saved or real id of 0 does not grant the privilege
    ((1000, 1000, 1000), (0, 0, 0), "uid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 1000), (0, 0, 0), "gid", (2000, 2000, 2000), E_PERM),
    ((0, 1000, 1000), (1000, 1000, 1000), "uid", (2000, 2000, 2000), E_PERM),
    ((0, 1000, 1000), (1000, 1000, 1000), "gid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 0), (1000, 1000, 1000), "uid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 0), (1000, 1000, 1000), "gid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 1000), (1000, 1000, 0), "uid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 1000), (1000, 1000, 0), "gid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 1000), (1000, 1000, 1000), "uid", (2000, 2000, 2000), E_PERM),
    ((1000, 1000, 1000), (1000, 1000, 1000), "gid", (2000, 2000, 2000), E_PERM),
    # unprivileged: the ids it holds are allowed
    ((1000, 1000, 1000), (1000, 1000, 1000), "uid", (1000, 1000, 1000), E_OK),
    ((1000, 1000, 1000), (0, 0, 0), "gid", (0, 0, 0), E_OK),
    # unprivileged: an id it does not hold is EPERM
    ((1000, 1000, 1000), (1000, 1000, 1000), "uid", (0, 0, 0), E_PERM),
    ((1000, 1000, 1000), (1000, 1000, 1000), "uid", (1000, 1000, 0), E_PERM),
    ((1000, 1000, 1000), (1000, 1000, 1000), "uid", (1000, 0, 1000), E_PERM),
    ((1000, 1000, 1000), (0, 0, 0), "gid", (1000, 1000, 1000), E_PERM),
]


def _replay(uid, gid, which, req):
    p = Program()
    name = "setresuid" if which == "uid" else "setresgid"
    p.syscalls = [Syscall(S.NR[name], name,
                          [Arg.lit(v) for v in req], ret_index=-1)]
    r = SysReplay(p)
    r.ids = tuple(uid)
    r.uid = uid[1]
    r.gids = tuple(gid)
    return r.replay().expects[0]


def test_the_measured_privilege_table():
    for uid, gid, which, req, want in CASES:
        got = _replay(uid, gid, which, req)
        assert got == want, (f"uid={uid} gid={gid} {which}{req}: "
                             f"model says {got}, Linux says {want}")


def test_the_saved_id_follows_the_effective_one_when_unprivileged():
    """setresuid(2): "If the real user ID is set to a non-zero value, or the
    effective user ID is set to a non-zero value, then the saved set-user-ID
    is set to the new effective user ID."

    Measured: from (1000, 1000, 0), setresuid(1000, 1000, 1000) leaves the
    saved id at 1000, not at the requested 0.
    """
    p = Program()
    p.syscalls = [Syscall(S.NR["setresuid"], "setresuid",
                          [Arg.lit(1000), Arg.lit(1000), Arg.lit(1000)],
                          ret_index=-1)]
    r = SysReplay(p)
    r.ids = (1000, 1000, 0)
    r.uid = 1000
    r.gids = (1000, 1000, 1000)
    r.replay()
    assert r.ids == (1000, 1000, 1000)


def test_a_privileged_caller_keeps_the_saved_id_it_asked_for():
    """Linux keeps the request; forcing the saved id to 0 invented a root
    the process did not have.

    Measured: setresuid(1000, 0, 500) as root leaves Uid: 1000 0 500 0.
    """
    p = Program()
    p.syscalls = [Syscall(S.NR["setresuid"], "setresuid",
                          [Arg.lit(1000), Arg.lit(0), Arg.lit(500)],
                          ret_index=-1)]
    r = SysReplay(p)
    r.ids = (0, 0, 0)
    r.uid = 0
    r.gids = (0, 0, 0)
    r.replay()
    assert r.ids == (1000, 0, 500)
