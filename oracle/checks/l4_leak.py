"""L4: did the filesystem's own accounting balance?

`leak-sb` only. The post image's superblock tally against a bit-by-bit walk of
its own block bitmap is self-consistent evidence: a kernel that allocates
without freeing leaves the bit set while the tally moves elsewhere, and nothing
a legitimate round does produces that disagreement.

`leak-bmp` stays out of the automatic stream on purpose. A round that
legitimately leaves files behind shrinks the free counts too, and telling that
apart from a leak needs the trace's structural delta, which only a caller that
tracked the round has. `leak.check_leak` still returns the raw pair.

The pre image must reconcile before anything is reported: a fixture whose tally
and bitmaps already disagree was damaged before the guest ran, and reporting it
would blame the kernel for the fuzzer's own poke.
"""
from ..base import Oracle


def leak_findings(pre_image, post_image):
    """L4 findings for a judgeable round, [] otherwise."""
    if pre_image is None or post_image is None:
        return []
    from .. import leak, leakcheck
    pre_sb = leakcheck.sb_counters(pre_image)
    if pre_sb is None or pre_sb != leakcheck.bitmap_counters(pre_image):
        return []
    out = []
    for f in leak.check_leak(pre_image, post_image):
        if f["kind"] != "leak-sb":
            continue
        sb, bm = f["sb"], f["bm"]
        out.append({
            "kind": "leak", "layer": "L4",
            "dedup": f"leak-sb:{bm[0] - sb[0]}/{bm[1] - sb[1]}",
            "detail": f["detail"]})
    return out


class LeakOracle(Oracle):
    """Superblock free counts disagree with the bitmap walk after the round.

    Gated exactly like the errno matrix, plus the images: a leak claim needs
    both ends of the round as bytes, and a perturbed image's accounting was
    already wrong before the guest touched it.
    """

    name = "l4.leak"
    layer = "L4"
    kind = "leak"
    gate = "boot finished + strict image + both images"

    def applies(self, r):
        # The superblock counters and the bitmap walk are read from two
        # images; a failed umount leaves the post image short of the
        # program's writes, so the two disagree for a reason that is not a
        # leak.
        return (not r.hung and not r.crashed
                and not getattr(r, "umount_failed", False)
                and r.strict_image and r.base_image is not None
                and r.post_image is not None)

    def check(self, r):
        return leak_findings(r.base_image, r.post_image)
