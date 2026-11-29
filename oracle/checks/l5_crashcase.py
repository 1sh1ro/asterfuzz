"""L5: is the state a power cut left behind one of the legal ones?

Only rounds that were actually cut mid-flight carry a synced snapshot worth
judging. A clean round's remount already proved persistence in L3, and running
`classify()` against an uncut image would just re-derive L3's answer.
"""
from ..base import Oracle


class CrashConsistencyOracle(Oracle):
    """A path is in a state the Hydra/SymC3 four-case matrix does not allow.

    The most rarely-applicable oracle in the set: `crash_state` is only built by
    a driver that deliberately cut the boot, and neither live driver does. It
    exists so that a cut-round harness can judge its own output without
    duplicating the classification.
    """

    name = "l5.crash-consistency"
    layer = "L5"
    kind = "crashcase"
    gate = "power cut + strict image + model"
    # No live driver builds a `crash_state`, so this gate cannot hold in a
    # normal run. It is marked inactive rather than left to look like a
    # check that ran and found nothing: the layer needs a power-cut harness
    # (a snapshot the guest can be killed from, a post-image taken after the
    # kill, and a model of the filesystem at the cut), and no live driver has
    # any of the three. The offline acceptance tool (`tools/crashcheck.sh`)
    # builds them, which is where the layer is exercised.
    active = False

    def applies(self, r):
        return (r.crash_state is not None and not r.hung and not r.crashed
                and not getattr(r, "umount_failed", False)
                and r.strict_image
                and r.post_image is not None and r.model is not None)

    def check(self, r):
        from ..crashcase import classify
        report = classify(r.post_image, r.crash_state, r.model.final_tree)
        out = []
        for v in report.get("violations", []):
            out.append({
                "kind": "crashcase", "layer": "L5",
                "dedup": "crashcase:" + v["kind"] + ":" + v.get("path", ""),
                "detail": (v.get("kind", "?") + " " + v.get("path", "")
                           + (": " + v["detail"] if v.get("detail") else ""))})
        return out
