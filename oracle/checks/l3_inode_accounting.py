"""L3f: does every file the guest reports still have a live inode behind it?

A remount can leave a name whose inode was never written: the dirent is on
disk but the inode's link count or allocation state is not, so the name
resolves to nothing (or to an inode the allocator considers free). `ls` still
prints the entry, so every check that only compares sizes and types says the
round was clean.

The evidence is the two fixtures: the image the guest mounted and the image it
left. Both are parsed with the same reader, so this is a byte fact about the
disk, not a prediction.
"""
from ..base import Oracle, digests


def orphaned_names(r):
    """["/x: name survived, inode freed|missing"] for names with no inode."""
    fixture = r.fixture
    if fixture is None or fixture.L is None:
        return []
    live = {}
    for path in r.real_ls:
        rel = path.lstrip("/")
        if not rel:
            continue
        try:
            ino = fixture._ino_of(rel)
        except (ValueError, AttributeError):
            live[path] = None
            continue
        rec = fixture.L.inode(ino) if ino is not None else None
        live[path] = rec

    out = []
    for path, rec in live.items():
        if path in r.pre_ls and path not in r.real_ls:
            continue                    # vanished: the preservation check's job
        if rec is None:
            out.append(f"{path}: listed after the remount, no inode behind it")
    return out


class InodeAccountingOracle(Oracle):
    """A path the guest lists after the remount has no inode on the disk.

    Sound on any mountable image: both ends are the guest's own listing and the
    host's parse of the same bytes. Gated only on the boot finishing.
    """

    name = "l3.inode-accounting"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + fixture + kernel listing"

    def applies(self, r):
        return (not r.hung and not r.crashed
                and r.fixture is not None and bool(r.real_ls))

    def check(self, r):
        bad = orphaned_names(r)
        if not bad:
            return []
        return [{
            "kind": "integrity", "layer": "L3",
            "dedup": "inode:" + digests(bad),
            "detail": (f"{len(bad)} path(s) the guest lists after the "
                       f"remount have no inode behind them: "
                       + "; ".join(bad[:6])
                       + ("; ..." if len(bad) > 6 else ""))}]
