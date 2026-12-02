"""A differential check of the credential model against the measured rule.

The table in test_model_cred_privilege.py pins a set of states; this one
walks the states the generator actually produces and compares the model's
answer with an independent implementation of the measured Linux rule:

  * privileged  <=>  euid == 0, for BOTH calls;
  * unprivileged: every requested value must be one of the three current
    values of the relevant triple, or the sentinel -1 ("leave alone");
  * the saved id afterwards is the new effective id when unprivileged, and
    exactly what was requested when privileged.

The sentinel is `(uid_t)-1`, which is the u32 all-ones value 0xffffffff.
The model reads arguments as 64-bit words, so it arrives as 4294967295 and
has to be folded before the comparison. The reference rule here folds it
too -- measured on Linux (5.15, as root):

    setresuid(4095, 0xffffffff, 2^31) -> ruid=4095 euid=0
    setresuid(4095, 0xfffffffe, 2^31) -> ruid=4095 euid=4294967294

Only the exact all-ones value is the sentinel. 0xfffffffe is an ordinary
uid, so folding every large uid would make this reference wrong in the
other direction -- and the uid boundary is where the Asterinas bug in
issue #90 lives.

The old rule -- "any of the relevant triple is 0", with the gids for
setresgid -- disagreed with this on 25 of the 252 credential calls the
generator produces in 300 seeds.  Each of those was a divergence from the
kernel, and each was reported as a defect.
"""
import random

from oracle import config, fs as fs_mod
from oracle.model import E_OK, E_PERM
from oracle.model.image import tree_from_image
from oracle.model.syscalls import SysReplay
from runner.generator import Generator


def linux_rule(uid, gid, which, want):
    """Linux's answer, from the measured rules."""
    # The privilege test ALWAYS looks at the effective UID, for both calls.
    if uid[1] == 0:
        return E_OK
    # Unprivileged: every requested value must be one of the three CURRENT
    # values of the relevant triple, or the sentinel ("leave alone").
    # The sentinel is the u32 all-ones value, and the kernel truncates the
    # argument to 32 bits *before* it compares -- so the truncation comes
    # first and the sentinel test comes second. Only then is the exact
    # all-ones value the sentinel, and 0xfffffffe is an ordinary uid.
    #
    # The order matters, and getting it wrong made this reference
    # disagree with the kernel on values the generator produces. Measured
    # on Linux (5.15), as uid 1000, asking for the effective uid:
    #
    #   setresuid(1000, 0x7fffffffffffffff, 1000) -> OK
    #   setresuid(1000, 0x000000007fffffff, 1000) -> EPERM
    #   setresuid(1000, 0x00000000ffffffff, 1000) -> OK
    #   setresuid(1000, 0x00000001ffffffff, 1000) -> OK
    #   setresuid(1000, 0xffffffff00000000, 1000) -> EPERM
    #
    # 0x7fffffffffffffff truncates to 0xffffffff, which is the sentinel,
    # so it leaves the effective uid alone. 0xffffffff00000000 truncates
    # to 0, which is an ordinary uid nobody holds -> EPERM.
    cur = uid if which == 0 else gid
    allowed = set(cur)
    for v in want:
        v = v & 0xFFFFFFFF
        if v == 0xFFFFFFFF:
            continue
        if v not in allowed:
            return E_PERM
    return E_OK


def _programs(n=300):
    drv = fs_mod.get("ext2")
    config.use_fs("ext2")
    seed = drv.make_seed(config.SEED_IMAGE)
    kinds = drv.image_kinds(seed)
    for s in range(1, n):
        rng = random.Random(s)
        g = Generator(rng, base_paths=sorted(kinds), base_kinds=kinds)
        yield s, g.generate(), tree_from_image(seed)


def test_the_model_matches_the_measured_credential_rule():
    checked = 0
    mismatches = []
    for s, prog, tree in _programs():
        R = SysReplay(prog, tree)
        for i, sc in enumerate(prog.syscalls):
            h = getattr(R, "sc_" + sc.name, None)
            if h is None:
                continue
            if sc.name in ("setresuid", "setresgid"):
                which = 0 if sc.name == "setresuid" else 1
                want = tuple(R._int(R._a(sc, k)) for k in range(3))
                linux = linux_rule(R.ids, R.gids, which, want)
                model = h(sc)
                checked += 1
                if model != linux:
                    mismatches.append(
                        f"seed={s} op{i} {sc.name} ids={R.ids} gids={R.gids} "
                        f"want={want}: model says {model}, Linux says {linux}")
            else:
                try:
                    h(sc)
                except Exception:
                    pass
    assert checked > 100, f"only {checked} credential calls were exercised"
    assert not mismatches, "\n".join(mismatches[:10])
