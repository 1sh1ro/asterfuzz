"""L3d: did the bytes the program wrote actually reach the disk?

The model replays the program's write effects onto the pre-image
(`expect.Expected`), the guest's own post-remount md5sum walk supplies what the
kernel serves, and the two digests must agree.

This is the check that catches a write the kernel acknowledged and then
dropped: the size is right (so the tree check passes), the bytes are not.

Gated on `strict_image`: on a perturbed image the model parsed different bytes
from the ones the guest mounted, so its write expectation is fiction.
"""
from ..base import Oracle, digests
from .l3_privilege import FDTable, path_of_arg


def _int_arg(sc, idx):
    a = sc.args[idx] if idx < len(sc.args) else None
    return a.value if a is not None and not a.is_variable else 0


def readback_mismatches(r):
    """["readback /x: served .., model says .."] for written files."""
    from ..expect import Expected, buffer_of
    from ..model import STRING
    if not r.post_ct or r.base_image is None:
        return []
    exp = Expected(r.base_image)
    table = FDTable()
    pos = {}
    # Which descriptors were opened for appending.  A write on one of them
    # goes to the end of the file, not to the position the descriptor is
    # sitting at, so the expectation has to know.
    append = {}
    wrote = set()
    varval = [int.from_bytes(v.value or b"", "little")
              for v in r.prog.variables]
    for sc, row in zip(r.ops, r.trace):
        if row is None:
            break
        ok = row["errno"] == 0
        if ok and 0 <= sc.ret_index < len(varval):
            varval[sc.ret_index] = row["ret"]
        if sc.name == "openat" and ok:
            pth = None
            if len(sc.args) > 1 and sc.args[1].is_variable:
                j = sc.args[1].index
                if 0 <= j < len(r.prog.variables) \
                        and r.prog.variables[j].type == STRING:
                    pth = "/" + (r.prog.variables[j].as_str() or "").lstrip("/")
            fdno = row["ret"]
            if pth is not None and fdno >= 0:
                table.map[fdno] = pth
                pos[fdno] = 0
                # O_TRUNC empties the file at open, before any write: a rewrite
                # that shrinks the file keeps the old tail in the expectation
                # otherwise, and the served bytes then differ from a fiction we
                # wrote ourselves.
                flags = sc.args[2].value if len(sc.args) > 2 \
                    and not sc.args[2].is_variable else 0
                if flags & 0o1000:            # O_TRUNC
                    exp.note_truncate(pth, 0)
                if flags & 0o2000:            # O_APPEND
                    append[fdno] = True
                exp.note_open(pth)
        elif sc.name == "close" and ok:
            fdno = varval[sc.args[0].index] \
                if sc.args and sc.args[0].is_variable \
                and 0 <= sc.args[0].index < len(varval) else None
            table.map.pop(fdno, None)
            pos.pop(fdno, None)
            append.pop(fdno, None)
        elif sc.name in ("write", "writev", "pwrite64", "pwritev") and ok:
            fdno = varval[sc.args[0].index] \
                if sc.args and sc.args[0].is_variable \
                and 0 <= sc.args[0].index < len(varval) else None
            pth = table.map.get(fdno)
            if pth is None:
                continue
            off = 0
            if sc.name in ("pwrite64", "pwritev") and len(sc.args) > 3:
                a = sc.args[3]
                off = (a.value - (1 << 64) if getattr(a, "value", 0) >= (1 << 63)
                       else getattr(a, "value", 0)) if not a.is_variable else 0
            buf = buffer_of(r.prog, sc.args[1]) if len(sc.args) > 1 else b""
            n = row["ret"]
            if sc.name == "write" and 0 < n <= len(buf):
                # An appending descriptor writes at the *end* of the file,
                # not at the position it happens to be sitting at.  A
                # writev and a pwrite are not affected: a pwrite has an
                # explicit offset, and a writev on an appending
                # descriptor still appends -- but the trace hands back
                # one count for the whole call, so only the plain write
                # is booked here.
                if append.get(fdno):
                    at = len(exp.bytes_of(pth) or b"")
                else:
                    at = pos.get(fdno, 0)
                exp.note_write(pth, buf[:n], at + off)
                pos[fdno] = at + n
                wrote.add(pth)
    mism = []
    for pth in sorted(wrote):
        d = exp.digest(pth)
        if d is None:
            continue
        got = r.post_ct.get(pth)
        if got is None:
            continue            # file vanished: the tree check owns that
        if got != d:
            mism.append(f"readback {pth}: served {got[:8]}.., "
                        f"model says {d[:8]}..")
    return mism


class ReadbackOracle(Oracle):
    """A written file serves bytes the model's own write bookkeeping disagrees with."""

    name = "l3.readback"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + strict image + fixture"

    def applies(self, r):
        return (not r.hung and not r.crashed and r.strict_image
                and r.base_image is not None)

    def check(self, r):
        rb = readback_mismatches(r)
        if not rb:
            return []
        return [{
            "kind": "integrity", "layer": "L3",
            "dedup": "readback:" + digests(rb),
            "detail": (f"{len(rb)} written file(s) whose bytes the kernel "
                       f"served after the remount differ from what the "
                       f"model's own write bookkeeping says: "
                       + "; ".join(rb[:6])
                       + ("; ..." if len(rb) > 6 else ""))}]
