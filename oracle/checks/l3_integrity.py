"""L3e: does the remounted tree match what the program should have produced?

Two sources for "should":

  * the model's own replay, when it never desynced from the kernel;
  * past a divergence, the shadow replay -- a tree rebuilt from the kernel's own
    answers, which keeps the comparison sound where the model's would be
    fiction.

When even the shadow cannot interpret the program the comparison stays silent
rather than guessing.

Both key sets are lifted to absolute before they meet: the model's tree is
keyed relative to the mount point ("" is the mount point itself, which is how
the generator and the image parser both speak about paths) while `parse_ls`
keys from the listing root. Skipping that lift is not cosmetic -- it reports
every path in the image as missing and every path the guest listed as extra.
"""
from ..base import Oracle, digests
from ..model import shadow_tree
from ..roundctx import ROOT_PATHS

# One block. Anything larger hides a wrong-length write.
SIZE_TOLERANCE = 512


def tree_mismatches(r, real=None, want_tree=None, shadowed=False):
    """(mismatches, want_tree, shadowed) against what the program expected."""
    if real is None:
        real = r.real_ls
    if want_tree is None:
        if r.stop_at >= 0 and r.model is not None:
            sh = shadow_tree(r.prog, r.model.base, r.trace)
            if sh is None:
                return [], None, False
            want_tree = {("/" + k if k else "/"): v
                         for k, v in sh.nodes.items()}
            shadowed = True
        elif r.model is not None:
            want_tree = {("/" + k if k else "/"): v
                         for k, v in r.model.final_tree.items()}
        else:
            return [], None, False

    mism = []
    for p, node in want_tree.items():
        if p == "/":
            continue
        if p not in real:
            mism.append(f"missing {p}")
            continue
        got = real[p]
        if got["type"] != node["type"]:
            mism.append(f"type {p}: {got['type']} != {node['type']}")
        elif node["type"] == "file" \
                and abs(got["size"] - node["size"]) > SIZE_TOLERANCE:
            mism.append(f"size {p}: {got['size']} != {node['size']}")
    for p in real:
        if p not in want_tree and p not in ROOT_PATHS:
            mism.append(f"extra {p}")
    return mism, want_tree, shadowed


def integrity_due(hung: bool, crashed: bool, stop_at: int, strict_image: bool,
                  mism: list, shadowed: bool = False) -> bool:
    """Whether the model-derived comparison may be reported as a finding.

    Three ways to be unsound, each with its own guard. A hung or crashed boot
    never reached umount/sync, so the remounted dump describes a dirty or
    absent filesystem. An L2 divergence (stop_at >= 0) moved the model onto a
    state the kernel never had -- the depth campaign's first live run emitted
    nine integrity findings in ten minutes, and re-judging every one of its
    programs against its own console showed l2_desynced_at set each time. The
    shadow replay is what lifts that guard. A perturbed image leaves the model
    describing a different filesystem from the one the guest mounted.
    """
    if hung or crashed:
        return False
    if stop_at >= 0:
        return bool(strict_image and shadowed and mism)
    return bool(strict_image and mism)


class IntegrityOracle(Oracle):
    """The remounted tree differs from the tree the program should have produced.

    The most-gated oracle in the set: it is the only one whose expectation is
    entirely the model's, so it needs the model to have parsed the same bytes
    the guest mounted (`strict_image`), the boot to have finished, and -- past
    an L2 divergence -- a shadow replay that succeeded.
    """

    name = "l3.integrity"
    layer = "L3"
    kind = "integrity"
    gate = "strict image + model"

    def applies(self, r):
        return r.model is not None and r.strict_image

    def check(self, r):
        mism, _want, shadowed = tree_mismatches(r)
        if not integrity_due(r.hung, r.crashed, r.stop_at, r.strict_image,
                             mism, shadowed):
            return []
        return [{
            "kind": "integrity", "layer": "L3",
            "dedup": "integrity:" + digests(mism),
            "detail": (f"{len(mism)} mismatch(es): "
                       + "; ".join(mism[:6])
                       + ("; ..." if len(mism) > 6 else "")),
            "shadow": shadowed}]
