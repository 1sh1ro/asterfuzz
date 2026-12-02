"""L3g: did the guest's own `umount` of the test filesystem fail?

The init script syncs, unmounts and remounts before it lists the tree. When
the unmount fails, the byte evidence is early -- and the gate that silences
the byte comparisons (`umount_failed`) made the whole round read as clean:
a kernel that cannot unmount the filesystem it has just been serving produced
no finding at all.

The failure is its own fact about the round, so it is reported here,
independently of the gates it also drives. BusyBox prints
`umount: can't unmount /mnt: <errno>` (or, in some builds,
`umount: /mnt: <errno>`) and carries on, so the console line is the only
evidence there is -- there is nothing on disk to corroborate it, which is
why this oracle consults the console and nothing else.
"""
from ..base import Oracle, digests


class UnmountOracle(Oracle):
    """The unmount before the post-round dump failed.

    Sound on any mountable image and under any model: the evidence is the
    guest's own stderr on the console. The reason the check may be silent is
    the same reason the byte-evidence gates go silent -- no line, no failure
    -- so the gate here is "the console said so", not a judgement call.
    """

    name = "l3.unmount"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + unmount failure on the console"

    def applies(self, r):
        # A hung or crashed boot never reached its own `umount`, so there is
        # no failure to report -- the crash or hang is the finding, and the
        # byte-evidence gates are already shut for it.
        return not r.hung and not r.crashed

    def check(self, r):
        # getattr: a caller with no console (a unit test, a replay from
        # parsed facts) has no unmount outcome to report, and "unknown" must
        # not be read as "failed".
        err = getattr(r, "umount_error", "")
        if not err:
            return []
        return [{
            "kind": self.kind, "layer": self.layer,
            "dedup": "umount:" + digests([err]),
            "detail": (f"the guest failed to unmount the test filesystem "
                       f"before the post-round dump: umount: {err}")}]
