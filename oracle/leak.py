"""L4 wiring: the leak check as a function with a model-shaped interface.

check_leak(pre_image, post_image) -> findings list. The expectation is
the model's own accounting: the round started from pre_image, the model
predicts every allocation and deallocation the trace implies, and for a
round whose trace comes back even the expectation is simply "post ==
pre". A round that created files carries the delta with it — but the
three-way sanity (SB == bitmap within post, and post reconciles with
pre through the trace) is what this layer owns.

The catchable conditions, each naming itself:
  leak-sb    : post's superblock tally sits below the bitmap's truth
               (allocated but never freed, SB updated -> internal
               inconsistency only a leak produces)
  leak-bmp   : post's bitmap free count sits below pre's (bits lost
               forever, whatever the SB says)
"""
from . import leakcheck


def check_leak(pre_image: bytes, post_image: bytes):
    """Findings for disk-resource leakage across one round.

    Both images are the host-side bytes: pre is the fixture the guest
    mounted, post is what sync+umount left on the same disk. Returns a
    list of {kind, detail} dicts; empty means the round reconciled.
    Unreadable images return [] as well -- no expectation, no claim.
    """
    pre_sb = leakcheck.sb_counters(pre_image)
    pre_bm = leakcheck.bitmap_counters(pre_image)
    post_sb = leakcheck.sb_counters(post_image)
    post_bm = leakcheck.bitmap_counters(post_image)
    if None in (pre_sb, pre_bm, post_sb, post_bm):
        return []
    out = []
    if post_sb[0] != post_bm[0] or post_sb[1] != post_bm[1]:
        out.append({
            "kind": "leak-sb",
            "sb": post_sb,
            "bm": post_bm,
            "detail": (f"superblock says (blocks, inodes) free "
                       f"{post_sb}, bitmaps say {post_bm}: "
                       f"{post_bm[0] - post_sb[0]} block(s) and "
                       f"{post_bm[1] - post_sb[1]} inode(s) are marked "
                       f"allocated with no tally -- allocated but never "
                       f"freed")})
    if post_bm[0] < pre_bm[0] or post_bm[1] < pre_bm[1]:
        out.append({
            "kind": "leak-bmp",
            "detail": (f"bitmap free space shrank across the round: "
                       f"blocks {pre_bm[0]} -> {post_bm[0]}, "
                       f"inodes {pre_bm[1]} -> {post_bm[1]} (negative is "
                       f"normal for a round that left files behind; this "
                       f"flag belongs to the caller that knows the trace's "
                       f"structural delta)")})
    return out
