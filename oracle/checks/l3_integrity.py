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

# One block. Anything larger hides a wrong-length write -- but only for a
# size the model could not predict exactly.
#
# The tolerance exists for the sizes the model estimates rather than knows:
# a file inherited from the seed image, or one whose length came from a
# transfer whose size the model could not work out. Applied to an *exact*
# expectation it hides a wrong-length write, which is a real persistence bug
# the oracle then never reports.
#
# The tolerance therefore travels with the expectation. Each tree node
# carries the slack its own size deserves (`size_tol`), and the model's
# syscall handlers set it: a `truncate` states the length outright, so its
# expectation is compared exactly, while a length the model inherited or
# guessed keeps the block.
SIZE_TOLERANCE = 512


def _size_tolerance(node):
    """How far the guest's size may differ from the model's expectation."""
    tol = node.get("size_tol")
    return SIZE_TOLERANCE if tol is None else tol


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
                and abs(got["size"] - node["size"]) > _size_tolerance(node):
            mism.append(f"size {p}: {got['size']} != {node['size']}"
                         + ("" if _size_tolerance(node) == 0
                            else f" (tolerance {_size_tolerance(node)}B)"))
    for p in real:
        if p not in want_tree and p not in ROOT_PATHS:
            mism.append(f"extra {p}")
    return _drop_lossy_names(r, mism), want_tree, shadowed


# A name the listing cannot print or a parser cannot delimit. `ls -laR` is a
# text format and these are the bytes it loses:
#
#   * a whitespace or control byte inside the name -- the line splits on the
#     space, and BusyBox renders a control byte as `?`;
#   * `?` itself, because BusyBox already substituted it for an unprintable
#     byte and the original cannot be recovered;
#   * a leading `-`, which the regex's type column claims;
#   * an empty or whitespace-only name.
#
# Measured on the 122 campaign (74 saved cases): 18 of the 59 L3 findings name
# such a path, and for the clearest of them the byte image holds `a b` while
# the listing yielded `b` -- the filesystem is consistent, the listing is not
# expressive. A comparison that reports those as tree mismatches makes the
# oracle look 30% wrong.
def _lossy_name_reason(path: str):
    leaf = path.rsplit("/", 1)[-1]
    if leaf == "":
        return "empty name"
    if leaf in (".", ".."):
        return "ls prints it as the directory itself"
    if leaf.startswith("-"):
        return "leading dash"
    if any(ord(c) < 0x20 or ord(c) >= 0x7f for c in leaf):
        return "control or non-ASCII byte"
    if any(c.isspace() for c in leaf):
        return "whitespace in the name"
    if "?" in leaf:
        return "BusyBox substituted ? for a byte it cannot print"
    return None

def _walk_image_names(rd, rel="", depth=0, out=None):
    """Every relative path the byte image holds."""
    if out is None:
        out = set()
    if depth > 8:
        return out
    try:
        ino = rd._ino_of(rel) if rel else 2
    except Exception:                                        # noqa: BLE001
        return out
    for _, ci, raw in rd._dirents(ino):
        name = raw.decode(errors="replace")
        if name in (".", ".."):
            continue
        p = f"{rel}/{name}" if rel else name
        out.add(p)
        rec = rd.L.inode(ci) if rd.L is not None else None
        mode = (rec[1] if rec is not None else 0) or 0
        if mode & 0o170000 == 0o040000:
            _walk_image_names(rd, p, depth + 1, out)
    return out



def _drop_lossy_names(r, mism):
    """Mismatches whose path the listing cannot represent, removed.

    Two shapes are dropped, both of which a name like `a b` produces on its
    own: the real path reported `missing` (the listing's parse produced `b`),
    and the fragment reported `extra`/`missing` because the parse split it out
    of the same line. A path that IS one of those names in the byte image is
    treated the same way, so the two halves cancel instead of doubling.
    """
    if not mism:
        return mism
    lossy = set()
    post = getattr(r, "post_image", None)
    if post is not None:
        try:
            from ..imageread import Reader
            lossy = {p for p in _walk_image_names(Reader(post))
                     if _lossy_name_reason("/" + p)}
        except Exception:                                    # noqa: BLE001
            lossy = set()
    kept = []
    for line in mism:
        verb, _, rest = line.partition(" ")
        path = rest.split(":", 1)[0] if verb in ("type", "size") else rest
        rel = path.lstrip("/")
        if _lossy_name_reason(path):
            continue
        if rel in lossy:
            continue
        # The tail of a lossy sibling: "/b" is what parsing "a b" leaves.
        leaf = rel.rsplit("/", 1)[-1]
        if leaf and any(q.endswith(" " + leaf) for q in lossy):
            continue
        kept.append(line)
    return kept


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
        # A failed umount leaves the post image without the program's writes,
        # while the remount lists a filesystem the guest never flushed. The
        # tree comparison then reports names the kernel had created as
        # missing. Measured: 7 unique integrity cases, every one carrying
        # "can't unmount /mnt: No space left on device" on the console.
        # A filesystem whose init takes no post-state snapshot (ramfs: a
        # remount would be a new, empty filesystem, so the snapshot would
        # only lie) has no `real_ls`, and `tree_mismatches` then reports
        # every node as missing. There is nothing to compare, so the check
        # does not apply -- the round is still judged by L1, L2 and the
        # pre-state-only L3 checks.
        return (r.model is not None and r.strict_image
                and getattr(r, "real_ls", None)
                and not getattr(r, "umount_failed", False))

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
