"""L3h: does O_DIRECT serve the same bytes as a buffered read of the same file?

Both reads are the kernel's own answers and need no model: the same path,
the same offset and the same byte count must come back identical whichever
way the descriptor was opened. The exFAT driver computes an O_DIRECT
block's physical address as `cluster_id * cluster_size` instead of
`cluster_to_off(cluster_id)`, so a file whose clusters do not start at the
head of the heap serves bytes from somewhere else on disk. A buffered read
of the same range goes through the page cache and is correct, so the two
answers differ -- and that disagreement is the finding, with no expectation
about what the right bytes are.

The executor digests the first `min(ret, 256)` bytes of every read it can
name a destination for. A comparison therefore covers that window only, and
a short read is compared at the length the shorter side returned.
"""
from ..base import Oracle, digests
from .l3_privilege import FDTable, _int_arg, path_of_arg

O_DIRECT = 0o40000
DIGEST_MAX = 256
# Only these hand back file bytes and are digested by the executor; readv and
# the preadv family are not digested, so a comparison against them would be
# against nothing.
BUFFERED_READS = ("read", "pread64")


def read_observations(r):
    """[(op index, path, offset, length, digest, direct)] for digested reads.

    `offset` is where the read started: a `pread64` says so, a `read` uses the
    descriptor's cursor which this advances the way the kernel does. The
    opening flags decide `direct` and come from the `openat` that produced the
    descriptor -- not from the trace, which does not record them.
    """
    table = FDTable()
    direct = {}                 # fd number -> opened with O_DIRECT
    cursor = {}                 # fd number -> next `read` offset
    out = []
    for i, (sc, row) in enumerate(zip(r.ops, r.trace)):
        opened = table.fold(sc, row, r.prog)
        if opened is not None and sc.name == "openat" and row is not None:
            # The descriptor is the open's return; `fd_of` reads the dirfd
            # argument for an openat and would name the wrong one.
            fd = row["ret"]
            direct[fd] = bool(_int_arg(sc, 2) & O_DIRECT)
            cursor[fd] = 0
            continue
        if sc.name == "close":
            fd = table.fd_of(sc)
            if fd is not None:
                direct.pop(fd, None)
                cursor.pop(fd, None)
            continue
        if (sc.name not in BUFFERED_READS or row is None
                or row["errno"] != 0 or not row.get("md5")):
            continue
        fd = table.fd_of(sc)
        if fd is None:
            continue
        path = table.map.get(fd)
        if path is None:
            continue
        if sc.name == "pread64":
            offset = _int_arg(sc, 3)
        else:
            offset = cursor.get(fd, 0)
        length = min(row["ret"], DIGEST_MAX)
        if length <= 0:
            continue
        out.append((i, path, offset, length, row["md5"], direct.get(fd, False)))
        if sc.name == "read":
            cursor[fd] = offset + row["ret"]
    return out


def read_consistency_mismatches(r):
    """["/x @0+256: buffered .. != O_DIRECT .."] for ranges read both ways."""
    obs = read_observations(r)
    by_key = {}
    for _i, path, offset, length, digest, is_direct in obs:
        by_key.setdefault((path, offset, length), {"buffered": set(), "direct": set()})
        by_key[(path, offset, length)]["direct" if is_direct else "buffered"].add(
            digest)
    mism = []
    for (path, offset, length), sides in sorted(by_key.items()):
        if not sides["buffered"] or not sides["direct"]:
            continue
        # A digest is over the whole window it was taken on and cannot be
        # shortened, so only reads that covered the same number of bytes
        # make the same claim. A short read is its own range.
        want = set(sides["buffered"])
        got = set(sides["direct"])
        if want != got:
            mism.append(f"{path} @{offset}+{length}: buffered "
                        f"{sorted(want)[0][:8]}.. != O_DIRECT "
                        f"{sorted(got)[0][:8]}..")
    return mism


class ReadConsistencyOracle(Oracle):
    """O_DIRECT and a buffered read of the same file range disagree.

    Model-free by construction -- both sides are the kernel's own digests --
    so it is the one content check that speaks on a filesystem the symbolic
    model cannot read (exFAT today). Gated on the boot finishing.
    """

    name = "l3.read-consistency"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + a range read both buffered and O_DIRECT"

    def applies(self, r):
        return not r.hung and not r.crashed

    def check(self, r):
        mism = read_consistency_mismatches(r)
        if not mism:
            return []
        return [{
            "kind": self.kind, "layer": self.layer,
            "dedup": "readdirect:" + digests(mism),
            "detail": (f"{len(mism)} range(s) where O_DIRECT and a buffered "
                       f"read of the same file disagree: "
                       + "; ".join(mism[:6])
                       + ("; ..." if len(mism) > 6 else ""))}]
