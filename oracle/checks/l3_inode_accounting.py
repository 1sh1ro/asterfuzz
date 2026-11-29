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
from ..imageread import Reader


def orphaned_names(r):
    """["/x: name survived, inode freed|missing"] for names with no inode."""
    # The listing describes the image the guest left, so that image is the
    # evidence. The fixture is the image it *mounted*: every file the program
    # created is absent from it by construction, and looking there reported
    # every creation as an orphan (measured on 122: /d1/empty/node has inode
    # 22 in the post image and was reported in 5 of 5 rounds).
    if r.post_image is None:
        return []
    reader = Reader(r.post_image)
    if reader.L is None:
        return []
    out = []
    # Every name the byte image holds, for the lossy-sibling test below.
    img_names = set()
    try:
        from .l3_integrity import _walk_image_names
        img_names = _walk_image_names(reader)
    except Exception:                                        # noqa: BLE001
        img_names = set()
    for path in r.real_ls:
        rel = path.lstrip("/")
        if not rel:
            continue
        try:
            ino = reader._ino_of(rel)
        except (ValueError, AttributeError):
            ino = None
        rec = reader.L.inode(ino) if ino is not None else None
        if rec is None:
            # `/d1/sub/b` with `a b` in the same directory is the parser's
            # tail: `ls -laR` prints the name, `parse_ls` splits on the space,
            # and the tail lands in the listing as a path of its own. The
            # image has the real name, so this is not a lost inode.
            leaf = rel.rsplit("/", 1)[-1]
            if any(q.endswith(" " + leaf) for q in img_names):
                continue
            out.append(f"{path}: listed after the remount, no inode behind it")
    return out


class InodeAccountingOracle(Oracle):
    """A path the guest lists after the remount has no inode on the disk.

    Sound on any mountable image: both ends are the guest's own listing and the
    host's parse of the same bytes. Gated on the boot finishing AND on the
    guest having unmounted cleanly.
    """

    name = "l3.inode-accounting"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + clean umount + post image + kernel listing"

    def applies(self, r):
        # A failed umount invalidates the byte evidence, and this check is
        # nothing but byte evidence: post.img is then whatever the host had
        # been handed at that moment, while the listing describes what the
        # kernel still held in memory. Every name the kernel had created but
        # not yet written back reads as "no inode behind it" -- the filesystem
        # was fine, the snapshot was early.
        #
        # Measured on the 122 campaign: 5 of the 59 saved L3 cases carry
        # `umount: can't unmount /mnt: No space left on device` on the console.
        # Replaying one of them (l3-integrity-29cfb90132f06593) shows the guest
        # listing /d1/sub/dir while both the recorded post.img and a fresh
        # replay's post.img lack it, and host Linux running the same program
        # does write it. The name was real; the snapshot was early.
        return (not r.hung and not r.crashed
                and r.post_image is not None and bool(r.real_ls)
                # getattr: a caller with no console (a unit test, a replay
                # from parsed facts) has no unmount outcome to report, and
                # "unknown" must not be read as "failed".
                and not getattr(r, "umount_failed", False))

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
