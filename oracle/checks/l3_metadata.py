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
from ..checks.l3_privilege import FDTable, path_of_arg, s64

# Calls whose explicit purpose is to change a path's mode or ownership, and
# the argument slot that names the path.
_META_CALLS = {
    "chmod": (0,), "fchmodat": (1,), "fchmodat2": (1,),
    "chown": (0,), "lchown": (0,), "fchownat": (1,),
}

# Calls that change a path's metadata without saying so in their name, and
# the argument slot that names the *destination*.
#
# A rename gives the destination the source's inode, so the destination's
# mode, owner and size become the source's. The guest's
# `rename("many/m40", "d1/a_none")` left `d1/a_none` with mode 0644 --
# the source's -- where it had been 0000. The metadata check did not know
# a rename touches the destination, so it reported the destination's new
# mode as drift nobody in the round had caused.
#
# Measured on Linux 5.15: renaming a 0644 file onto a 0000 file leaves it
# 0644.
_RENAME_CALLS = {
    "rename": (1,), "renameat": (3,), "renameat2": (3,),
}

# Calls whose explicit purpose is to change a path's metadata, and whose
# target is a descriptor rather than a pathname. The descriptor names the
# file just as well as a path does -- it is the same inode -- and a program
# that opens a file and then chmods it has touched that path even though no
# pathname appears in the call.
_FD_META_CALLS = frozenset({
    "fchmod", "fchown", "fsetxattr",
})


def _touched(r):
    """Paths the program explicitly targeted with a metadata call.

    A pathname call names its path directly. A descriptor call names the file
    the descriptor was opened on, which the fd table carries: the trace's
    own return values are kernel facts, so the mapping from descriptor number
    to path is the guest's own answer and not the model's guess.

    Without this, a program that opened a file and then chmodded it looked
    like it had never touched that path, and the oracle reported the
    program's own change back as an unexplained one.
    """
    out = set()
    table = FDTable()
    trace = getattr(r, "trace", None) or []
    for i, sc in enumerate(r.ops):
        row = trace[i] if i < len(trace) else None
        table.fold(sc, row, r.prog)
        for idx in _META_CALLS.get(sc.name, ()):
            p = path_of_arg(sc, r.prog, idx)
            if p:
                out.add("/" + p.lstrip("/"))
        for idx in _RENAME_CALLS.get(sc.name, ()):
            p = path_of_arg(sc, r.prog, idx)
            if p:
                out.add("/" + p.lstrip("/"))
        if sc.name in _FD_META_CALLS:
            # Only a call that actually succeeded changed anything.
            if row is None or row["errno"] != 0:
                continue
            p = _fd_path(r.prog, sc, table)
            if p:
                out.add("/" + p.lstrip("/"))
    return _with_hardlinks(r, out)


def _with_hardlinks(r, touched):
    """Add every other name of an inode the program touched.

    Two names for one inode are one file. A program that chowns
    "d2/sub/alias" changes the owner of that inode, and every other name
    for it -- "d1/hub", "d1/hl/hard1", "d1/hl/hard2" -- is the same file
    with the same new owner. The listing is per path, so the check saw
    three paths whose uid had changed and that the program had "never
    touched", and reported the program's own change back as unexplained
    drift. That was the finding `metadata:53b1e73b1e86`.

    The model tree is what knows the grouping: the paths naming one inode
    share one node object, so identity is the link.
    """
    model = getattr(r, "model", None)
    tree = getattr(model, "base", None) if model is not None else None
    nodes = getattr(tree, "nodes", None)
    if not nodes:
        return touched
    by_node = {}
    for path, node in nodes.items():
        if not path:
            continue
        by_node.setdefault(id(node), []).append("/" + path.lstrip("/"))
    out = set(touched)
    for path in touched:
        node = nodes.get(path.lstrip("/"))
        if node is None:
            continue
        out.update(by_node.get(id(node), ()))
    return out


def _fd_path(prog, sc, table):
    """The path a descriptor-targeted metadata call names, if it names one.

    The lookup is strict: the descriptor has to resolve to a path the fd
    table actually holds. `fd_target()` falls back to the table's most
    recent entry when the descriptor does not resolve, which is the right
    default for a write (a wrong path still means the program wrote
    something) but the wrong one here: exempting a path the program never
    touched is exactly the false positive this oracle exists to avoid.
    """
    if not sc.args:
        return None
    a = sc.args[0]
    fd = None
    if a.is_variable:
        if a.index in table.var_fd:
            fd = table.var_fd[a.index]
        elif 0 <= a.index < len(prog.variables):
            raw = prog.variables[a.index].value or b"\x00" * 8
            fd = int.from_bytes(raw[:8].ljust(8, b"\x00"), "little",
                                signed=False) & 0xffffffff
    else:
        fd = s64(a.value)
    return table.map.get(fd)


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
