"""L3b: did a file the program never wrote change its bytes?

Two comparisons, both model-free:

  * within one boot -- the pre-program md5 walk vs the post-remount walk. This
    catches the kernel losing or corrupting a file it listed itself.
  * against the fixture -- served bytes vs the bytes the image held. A
    mutator's flip in a data block is served identically before and after the
    program, so only this end can see it.

Files the program successfully wrote are excluded: their bytes are expected to
differ, and the exclusion is every string variable rather than just the acted-
on ones, because a write through a descriptor names its file indirectly. An
over-wide exclusion can only miss a finding, never manufacture one.
"""
from ..base import Oracle, digests


def untouched_mismatches(r):
    """["content /x: ...", "fixture /y: ..."] for files the program never wrote."""
    pre_ct, post_ct = r.pre_ct, r.post_ct
    if not pre_ct or not post_ct:
        return []
    writable = r.touched_paths
    mism = []
    for path, digest in pre_ct.items():
        if path in writable or path not in post_ct:
            continue
        if post_ct[path] != digest:
            mism.append(f"content {path}: {digest[:8]}.. != "
                        f"{post_ct[path][:8]}..")
            continue
        want = r.fixture_digest(path.lstrip("/"))
        if want is not None and post_ct[path] != want:
            mism.append(f"fixture {path}: served {post_ct[path][:8]}.., "
                        f"fixture has {want[:8]}..")
    return mism


class ContentOracle(Oracle):
    """A file the program did not write carries different bytes afterwards.

    Sound on any mountable image: both ends the guest's own md5sum, and the
    fixture is bytes on the host's disk. Gated only on the boot finishing --
    a boot cut mid-programme has no trustworthy post-walk.
    """

    name = "l3.content"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished"

    def applies(self, r):
        return not r.hung and not r.crashed

    def check(self, r):
        mism = untouched_mismatches(r)
        if not mism:
            return []
        return [{
            "kind": "integrity", "layer": "L3",
            "dedup": "content:" + digests(mism),
            "detail": (f"{len(mism)} file(s) the program never wrote changed "
                       f"content across the program: "
                       + "; ".join(mism[:6])
                       + ("; ..." if len(mism) > 6 else ""))}]
