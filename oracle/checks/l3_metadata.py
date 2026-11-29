"""L3g: metadata the program never asked to change changed anyway.

`ls -laR` carries uid, gid and the mode string as well as type and size. The
existing L3 checks compare type/size, so a descriptor obtained from a socket
inode can fchmod/fchown it (#4116), and a new entry in a setgid directory can
inherit the wrong gid/mode (#4091), without any finding.

This oracle compares the guest's own pre-program and post-remount listings.
A metadata change on a path the program explicitly chmod/chown'd, or a newly
created path, is expected; a change on an untouched pre-existing path is not.
Both ends are the kernel's output, so this is sound on any mountable image.
"""
from ..base import Oracle, digests
from ..checks.l3_privilege import path_of_arg

# Calls whose explicit purpose is to change a path's mode or ownership.
_META_CALLS = {
    "chmod": (0,), "fchmodat": (1,), "fchmodat2": (1,),
    "chown": (0,), "lchown": (0,), "fchownat": (1,),
}


def _touched(r):
    """Paths the program explicitly targeted with a metadata call."""
    out = set()
    for sc in r.ops:
        for idx in _META_CALLS.get(sc.name, ()):
            p = path_of_arg(sc, r.prog, idx)
            if p:
                out.add("/" + p.lstrip("/"))
    return out


def metadata_drift(r):
    """["metadata /x: mode/uid/gid changed"] for untouched pre-existing paths."""
    if not r.pre_ls or not r.real_ls:
        return []
    touched = _touched(r)
    out = []
    for path, before in r.pre_ls.items():
        after = r.real_ls.get(path)
        if after is None or path in touched:
            continue
        for field in ("mode", "uid", "gid"):
            b, a = before.get(field), after.get(field)
            if b is not None and a is not None and b != a:
                out.append(f"metadata {path}: {field} {b} -> {a}")
    return out


class MetadataOracle(Oracle):
    """A path the program never chmod/chown'd changed mode, uid or gid."""

    name = "l3.metadata"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + two listings"

    def applies(self, r):
        return not r.hung and not r.crashed and bool(r.pre_ls) and bool(r.real_ls)

    def check(self, r):
        bad = metadata_drift(r)
        return [{"kind": self.kind, "layer": self.layer,
                 "dedup": "metadata:" + digests(bad),
                 "detail": "; ".join(bad[:6])}] if bad else []
