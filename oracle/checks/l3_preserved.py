"""L3a: did the kernel lose a path it had itself listed?

Compare the guest's own pre-program listing (`[LS0]`) with its post-remount
listing (`[LS]`), minus the paths the program itself names. Neither side
consults the symbolic model, so a perturbed image cannot manufacture a
divergence: on a fixture whose /lost+found dirent was crossed the parser swore
the path existed while the kernel dropped it at mount, and that disagreement
used to be reported as a finding.

The exclusion is wider than it looks: every path any string variable names is
dropped, not just the ones an op acts on. A syscall program names a dozen
strings of which most are never used, and that is the right trade -- a name
the program never mentions cannot explain a disappearance, and dropping the
rest can only hide findings, never manufacture one.
"""
from ..base import Oracle, digests


def preserved_lost(r):
    """["vanished /x", "retyped /y: ..."] for paths the kernel dropped."""
    if not r.pre_ls or not r.real_ls:
        return []
    pre, real = r.pre_ls, r.real_ls
    touched = r.touched_paths
    lost = []
    for path, node in pre.items():
        if path == "/" or path in touched:
            continue
        if path not in real:
            lost.append(f"vanished {path}")
        elif real[path]["type"] != node["type"]:
            lost.append(f"retyped {path}: {real[path]['type']} != {node['type']}")
    return lost


class PreservedOracle(Oracle):
    """A path the kernel listed before the program ran is gone or retyped.

    Sound on any mountable image: both ends are the kernel's own output. The
    only gate is that the boot finished -- a hung or crashed boot never
    reached umount, so its post-remount listing describes a dirty filesystem
    rather than a loss.
    """

    name = "l3.preserved"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished"

    def applies(self, r):
        return not r.hung and not r.crashed

    def check(self, r):
        lost = preserved_lost(r)
        if not lost:
            return []
        return [{
            "kind": "integrity", "layer": "L3",
            "dedup": "preserved:" + digests(lost),
            "detail": (f"{len(lost)} path(s) the kernel itself listed before "
                       f"the program ran are gone or retyped after the "
                       f"remount, and no string variable names them: "
                       + "; ".join(lost[:6])
                       + ("; ..." if len(lost) > 6 else ""))}]
