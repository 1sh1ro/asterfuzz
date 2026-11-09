"""L3c: privilege escalation, judged on bytes rather than on predicted errnos.

Two oracles, mirrors of each other:

  WritePrivilegeOracle  a file the FIXTURE owns as a non-root uid changed
                        content with no write the trace explains at euid 0 or
                        the owner.
  ReadPrivilegeOracle   a read returned a non-root-owned file's bytes while the
                        euid was neither root nor the owner.

Both rest on three facts, none of which is a model errno prediction:

  (a) the bytes -- the guest's own md5 walks, or the `md5=` the executor
      printed over a read's destination buffer;
  (b) the owner -- parsed from the fixture image with ext2fmt, a fact about
      the disk;
  (c) the privilege -- `euid_timeline`, arithmetic on the setresuid calls, plus
      the trace row saying whether the kernel answered the write with success.

The separation matters: a model that predicts every errno wrong still yields a
correct timeline and correct bytes, so these two checks survive a broken model.
That is why neither is gated on `strict_image`.

`FDTable` is shared by both. Before this, each walk had its own copy of the
open/close replay -- two of them inside one function -- and the copies could
drift apart.
"""
from ..base import Oracle, digests
from ..model import canon


# Calls whose bytes-on-disk effect this layer judges. A mode or owner change is
# not a content change: that is L2's business, where the permission rules live.
CONTENT_MUTATORS = frozenset({
    "write", "pwrite64", "writev", "pwritev", "ftruncate", "truncate",
    "fallocate", "sendfile", "copy_file_range", "splice",
})

# The read-family calls whose console line carries a digest (mirrors
# read_dst_slot in oracle/sysexec.c).
READ_FAMILY = frozenset({
    "read", "pread64", "readv", "preadv", "preadv2",
    "getxattr", "lgetxattr", "fgetxattr",
    "listxattr", "llistxattr", "flistxattr",
})


def s64(v):
    """A syscall argument as the signed 64-bit integer the kernel sees."""
    v &= (1 << 64) - 1
    return v - (1 << 64) if v & (1 << 63) else v


def path_of_arg(sc, prog, idx):
    """The relative path a call's idx-th argument names, if it is one."""
    from ..model import STRING
    if idx >= len(sc.args):
        return None
    a = sc.args[idx]
    if not a.is_variable or not 0 <= a.index < len(prog.variables):
        return None
    v = prog.variables[a.index]
    if v.type == STRING:
        return canon(v.as_str() or "")
    return None


def fd_target(prog, sc, fd_map, var_fd=None):
    """The path a call's first argument resolves to through the fd table.

    The descriptor is carried either as a literal or in a variable's bytes. The
    variable route is the interesting one: the guest's executor writes the
    kernel's return value into the variable, so by the time a later read() runs
    the bytes hold the descriptor number. A console that did not come from a
    guest run may still have zeros there, so a variable whose bytes name no
    live descriptor falls through to the table's most recent entry rather than
    guessing.
    """
    if not sc.args:
        return None
    a = sc.args[0]
    fd = None
    if a.is_variable:
        if var_fd is not None and a.index in var_fd:
            fd = var_fd[a.index]
        elif 0 <= a.index < len(prog.variables):
            raw = prog.variables[a.index].value or b"\x00" * 8
            fd = int.from_bytes(raw[:8].ljust(8, b"\x00"), "little",
                                signed=False) & 0xffffffff
    else:
        fd = s64(a.value)
    got = fd_map.get(fd) if fd is not None else None
    if got is not None:
        return got
    live = [p for p in fd_map.values() if p]
    return live[-1] if live else None


def write_target(sc, prog, fd_path, var_fd=None):
    """The path a mutating op addresses: its path argument or its fd's file."""
    for slot in range(len(sc.args)):
        p = path_of_arg(sc, prog, slot)
        if p:
            return p
    return fd_target(prog, sc, fd_path, var_fd)


def read_target(sc, prog, fd_path, var_fd=None):
    """The path a read-family op addresses, the same way the executor does.

    A path-taking read (getxattr/lgetxattr/listxattr/llistxattr) names its
    object in an argument; a descriptor-taking one (read/pread64/fgetxattr/
    flistxattr) names it through the fd table.
    """
    for slot in range(len(sc.args)):
        p = path_of_arg(sc, prog, slot)
        if p:
            return p
    return fd_target(prog, sc, fd_path, var_fd)


class FDTable:
    """fd number -> path, advanced through the ops in order.

    The numbers come from the trace's own return values (`r=<fd>` on a
    successful open), which are kernel facts. `var_fd` maps a variable index to
    the last descriptor the kernel stored in it, so a call whose fd argument is
    a variable resolves through the kernel's answer rather than the variable's
    stale bytes.
    """

    __slots__ = ("map", "var_fd")

    def __init__(self):
        self.map = {0: None, 1: None, 2: None}     # the guest's console stdio
        self.var_fd = {}

    def fold(self, sc, row, prog):
        """Fold one op in. Returns the path it opened on success, else None."""
        if (row is not None and row["errno"] == 0 and row["ret"] >= 0
                and getattr(sc, "ret_index", -1) >= 0):
            self.var_fd[sc.ret_index] = row["ret"]
        if sc.name == "openat" and row is not None and row["errno"] == 0 \
                and row["ret"] >= 0:
            path = path_of_arg(sc, prog, 1)
            self.map[row["ret"]] = path
            return path
        if sc.name == "close" and row is not None and row["errno"] == 0:
            self.map.pop(row["ret"], None)
        return None


def write_privilege_violations(r, euid_timeline=None):
    """(violations, checked, exempted) for the write-side invariant.

    Every successful content-mutating op is recorded with the euid it ran at,
    not just the first: a file written twice at two euids has to be excused
    twice, and first-write-wins would let an early root write mask a later
    unprivileged one on the same file -- exactly the shape an escalation takes.
    """
    if euid_timeline is None:
        euid_timeline = getattr(r.model, "euid_timeline", None)
    if r.base_image is None or euid_timeline is None:
        return [], 0, 0
    pre_ct, post_ct = r.pre_ct, r.post_ct
    if not pre_ct or not post_ct:
        return [], 0, 0

    owners = r.owners
    table = FDTable()
    exempt = {}
    for i, sc in enumerate(r.ops):
        row = r.trace[i] if i < len(r.trace) else None
        opened = table.fold(sc, row, r.prog)
        targets = [p for p in (path_of_arg(sc, r.prog, slot)
                               for slot in range(len(sc.args))) if p]
        if not targets and sc.args and sc.args[0].is_variable:
            t = fd_target(r.prog, sc, table.map, table.var_fd)
            if t:
                targets.append(t)
        elif opened and not targets:
            pass
        if sc.name not in CONTENT_MUTATORS:
            continue
        if row is None or row["errno"] != 0:
            continue                    # only a successful write changes bytes
        euid = euid_timeline[i] if i < len(euid_timeline) else 0
        for t in targets:
            if t:
                exempt.setdefault(t, []).append(euid)

    violations = []
    checked = exempted = 0
    for rel, owner_uid in owners.items():
        if owner_uid == 0:
            continue                    # root-owned: the invariant does not apply
        abs_path = "/" + rel
        b = post_ct.get(abs_path)
        if b is None:
            continue                    # vanished: the tree check's job
        a = pre_ct.get(abs_path)
        if a is None:
            a = r.fixture_digest(rel)
            if a is None:
                continue                # not readable on the host: no expectation
        checked += 1
        if a == b:
            continue
        euids = exempt.get(rel)
        if euids is not None and all(e == 0 or e == owner_uid for e in euids):
            exempted += 1
            continue
        bad = None if euids is None else sorted(
            {e for e in euids if e != 0 and e != owner_uid})
        why = (f" (a write reached it at euid {', '.join(map(str, bad))}, "
               f"neither 0 nor {owner_uid})" if bad
               else " (no write to it succeeded)")
        violations.append(
            f"priv {abs_path}: owner uid {owner_uid}, content changed "
            f"{a[:8]}.. -> {b[:8]}..{why}")
    return violations, checked, exempted


class WritePrivilegeOracle(Oracle):
    """A non-root-owned file's bytes changed with no privileged write to explain it.

    Not gated on `strict_image`: the fixture bytes and the guest's own walks are
    facts either way, and a round the model could not parse is exactly the
    round where this check still holds. Only the boot-finished gate applies.
    """

    name = "l3.write-privilege"
    layer = "L3"
    kind = "priv-escalation"

    def applies(self, r):
        return not r.hung and not r.crashed and r.base_image is not None

    def check(self, r):
        priv, _checked, _exempt = write_privilege_violations(r)
        if not priv:
            return []
        return [{
            "kind": "priv-escalation", "layer": "L3",
            "dedup": "priv:" + digests(priv),
            "detail": (f"{len(priv)} file(s) owned by a non-root uid changed "
                       f"content without a write the trace explains at euid 0 "
                       f"or the owner: "
                       + "; ".join(priv[:6])
                       + ("; ..." if len(priv) > 6 else ""))}]


def _read_digests(trace):
    """[(op index, hex digest)] for every read-family line carrying one."""
    out = []
    for i, row in enumerate(trace):
        if row and row.get("md5"):
            out.append((i, row["md5"]))
    return out


def read_privilege_violations(r, euid_timeline=None):
    """(violations, checked, matched, unknown) for the read-side invariant.

    A successful read is a violation when it returned a non-root-owned file's
    bytes while the euid was neither root nor the owner, or a root-owned file's
    bytes at any non-root euid -- `0600` on a root-owned file means exactly
    "nobody but root". A digest that does not match what the file held at all
    is also a violation: that is either a read of a different object or a
    corrupted serve.

    A refused read leaves no digest (no data flowed) and is skipped: the errno
    path is L2's.
    """
    from ..expect import Expected
    if euid_timeline is None:
        euid_timeline = getattr(r.model, "euid_timeline", None)
    digs = _read_digests(r.trace)
    if not digs or r.base_image is None or euid_timeline is None:
        return [], 0, 0, 0

    exp = Expected(r.base_image)
    table = FDTable()
    wrote = {}
    for i, sc in enumerate(r.ops):
        row = r.trace[i] if i < len(r.trace) else None
        opened = table.fold(sc, row, r.prog)
        if opened and r.fixture is not None:
            exp.note_open(opened)
        if sc.name not in CONTENT_MUTATORS:
            continue
        p = write_target(sc, r.prog, table.map, table.var_fd)
        if p is None:
            continue
        if row is not None and row["errno"] != 0:
            continue
        wrote[p] = None
        if sc.name in ("ftruncate", "truncate"):
            exp.note_truncate(p, _int_arg(sc, 1))
        elif sc.name in ("write", "pwrite64", "writev", "pwritev"):
            exp.note_write(p, _buffer_arg(r.prog, sc, 1), 0)

    violations = []
    checked = matched = unknown = 0
    # A second table: the read pass resolves each descriptor against the map as
    # it stood at THAT op, not the end state the write pass left behind.
    table = FDTable()
    digests_at = dict(digs)
    for i, (sc, row) in enumerate(zip(r.ops, r.trace)):
        if i not in digests_at:
            table.fold(sc, row, r.prog)
            continue
        digest = digests_at[i]
        if row["errno"] != 0:
            table.fold(sc, row, r.prog)
            continue                       # refused: L2's business
        path = read_target(sc, r.prog, table.map, table.var_fd)
        if path is None:
            unknown += 1                   # cannot name the object: skip
            table.fold(sc, row, r.prog)
            continue
        n = min(row["ret"], 256)
        euid = euid_timeline[i] if i < len(euid_timeline) else 0
        owner = r.owner_of(path)
        if owner is None:
            unknown += 1
            table.fold(sc, row, r.prog)
            continue
        checked += 1
        if path in wrote:
            want = exp.digest(path)
        else:
            want = r.fixture_digest(path, limit=n)
        if want is None:
            unknown += 1
            table.fold(sc, row, r.prog)
            continue
        if want != digest:
            violations.append(
                f"privread /{path}: read md5 {digest[:8]}.. but the file "
                f"held {want[:8]}.. at offset 0")
            table.fold(sc, row, r.prog)
            continue
        matched += 1
        if owner != 0 and euid != 0 and euid != owner:
            violations.append(
                f"privread /{path}: owner uid {owner}, read at euid {euid} "
                f"returned the file's bytes ({digest[:8]}..)")
        elif owner == 0 and euid != 0:
            # A root-owned file is not automatically off limits: 0644 is
            # world-readable, and a non-root read of it is exactly what the
            # mode bits permit. Only when the others class cannot read -- no
            # r bit for others -- does a successful non-root read mean the
            # permission check was bypassed.
            mode = r.mode_of(path)
            if mode is not None and not (mode & 0o004):
                violations.append(
                    f"privread /{path}: root-owned file mode {mode:04o} has no "
                    f"others-read bit, yet a read at euid {euid} returned its "
                    f"bytes ({digest[:8]}..)")
        table.fold(sc, row, r.prog)
    return violations, checked, matched, unknown


def _int_arg(sc, idx):
    a = sc.args[idx] if idx < len(sc.args) else None
    return a.value if a is not None and not a.is_variable else 0


def _buffer_arg(prog, sc, idx):
    a = sc.args[idx] if idx < len(sc.args) else None
    if a is None or not a.is_variable:
        return b""
    if not 0 <= a.index < len(prog.variables):
        return b""
    return bytes(prog.variables[a.index].value or b"")


class ReadPrivilegeOracle(Oracle):
    """A read handed back bytes the program had no business reading.

    Not gated on `strict_image` for the same reason as its write-side mirror:
    the digests are the guest's own, and the owner comes from the disk.
    """

    name = "l3.read-privilege"
    layer = "L3"
    kind = "priv-read"

    def applies(self, r):
        return not r.hung and not r.crashed and r.base_image is not None

    def check(self, r):
        rd, _checked, _matched, _unknown = read_privilege_violations(r)
        if not rd:
            return []
        return [{
            "kind": "priv-read", "layer": "L3",
            "dedup": "privread:" + digests(rd),
            "detail": (f"{len(rd)} read(s) returned content the program had "
                       f"no business reading: "
                       + "; ".join(rd[:6])
                       + ("; ..." if len(rd) > 6 else ""))}]
