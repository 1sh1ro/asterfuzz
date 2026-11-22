"""Five-layer oracle: crash markers, errno matrix, integrity, leak, crash
consistency.

L1: crash/hang detection from serial console (panic signatures, timeout).
L2: errno matrix — the model replay (model.py) derives an expected errno for
    every syscall in the program; a syscall the kernel answered differently is
    a finding. This is the layer that carries the run: the confirmed bugs
    are all errno divergences (a permission check answered the wrong way, a
    flag word accepted that Linux rejects).
L3: persistence — after remount, the `ls -laR` dump is compared with the
    model's final tree (type/size per path).
L4: leak — the image's own accounting: superblock free counts against a
    bit-by-bit walk of the block bitmap, and the post-round image reconciled
    with the pre-round one through the trace. `leak.py`.
L5: crash consistency — the image a power cut leaves behind must be in one of
    the states Hydra/SymC3 allows, per path, judged on whether its name and
    its inode persisted. `crashcase.py`.

L2 is deliberately fussy about when it is allowed to speak. A syscall the
model has no handler for, a syscall the kernel does not implement, and every
syscall after a divergence that moved the filesystem are all cases where the
model has nothing to say, and reporting them anyway is how an oracle that
finds nothing gets talked into finding something.
"""
import re
import hashlib

from . import config
from .imageread import Reader
from .model import E_NOSYS, E_PERM, STRING, canon, shadow_tree

PANIC_SIGNS = ["Uncaught panic", "Kernel panic", "not yet implemented",
               "attempt to divide by zero", "Triple fault"]

# `at /path/to/file.rs:135`. The line number is parsed out and thrown away:
# upstream moved `parse_gpt` down a few lines without fixing any of its three
# bugs, and a line-keyed baseline then reported every case both new and
# vanished at once. The same scheme is used for the canary baseline.
PANIC_AT_RE = re.compile(r"\bat (/\S+?\.rs):\d+")


def panic_signature(console: str, keyword: str) -> tuple[str, str]:
    """(dedup key, detail) for a panic, narrowed to what actually went wrong.

    A single `crash:Uncaught panic` key for every panic makes five distinct
    crashes look like one bug, and makes an out-of-memory task spawn
    indistinguishable from a divide-by-zero. Asterinas prints the message and
    a `at <file>:<line>` for every uncaught panic, so the signature uses the
    file plus the message and drops the line.

    Falls back to the bare keyword when the console does not have the shape
    (a truncated console, a different panic printer): a coarse signature is
    better than no finding.
    """
    at = PANIC_AT_RE.search(console)
    message = ""
    if keyword in console:
        tail = console.split(keyword, 1)[1]
        for line in tail.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            if line.startswith("at "):
                break
            message = line
            break
    # The kernel root is a build host's path; keep the part that identifies
    # the source file so two machines' consoles agree.
    path = ""
    if at:
        path = at.group(1)
        for root in ("/kernel/", "/ostd/"):
            if root in path:
                path = path[path.index(root) + 1:]
                break
        else:
            path = path.rsplit("/", 1)[-1]
    if not path and not message:
        return "crash:" + keyword, f"panic signature: {keyword}"
    narrow = message.split(":", 1)[0] if message else ""
    key = "crash:" + ":".join(p for p in (path, narrow) if p)
    detail = f"panic signature: {keyword}"
    if message:
        detail += f" -- {message}"
    if path:
        detail += f" at {path}"
    return key, detail

# sysexec prints one line per syscall it issued:
#   [SX 7] openat r=3 e=0
# `r` is the raw return value, `e` the errno (-errno) or 0 on success. Both
# are printed because they answer different questions: `e` is what L2 compares,
# and `r` is what L3 needs for the ops whose return value is data (open's
# descriptor, read's byte count) rather than a status.
SX_RE = re.compile(r"\[SX\s+(\d+)\]\s+(\w+)\s+r=(-?\d+)\s+e=(-?\d+)"
                    r"(?:\s+md5=([0-9a-f]{32}))?")


def _digest(messages) -> str:
    """A stable 12-hex-character identity for a set of finding messages.

    This cannot be `hash()`. Python randomises string hashing per process, and
    the engine runs this bridge as a fresh `python3` for every single exec, so
    two runs that report byte-identical mismatches got unrelated keys and the
    run's "distinct findings" count counted rediscoveries rather than distinct
    kernel behaviours. One real divergence was reported as 34.

    Hashing a digest of the sorted, newline-joined text makes the key a
    function of the finding's content, which is what a dedup key is supposed
    to be.
    """
    blob = "\n".join(sorted(messages)).encode("utf-8", "replace")
    return hashlib.sha1(blob).hexdigest()[:12]


def _integrity_finding_due(hung: bool, crashed: bool, stop_at: int,
                           strict_image: bool, mism: list,
                           shadowed: bool = False) -> bool:
    """Whether the model-derived L3 comparison may be reported as a finding.

    Three ways to be unsound, each with its own guard. A hung or crashed boot
    never reached umount/sync, so the remounted dump describes a dirty or
    absent filesystem. An L2 divergence (stop_at >= 0) moved the model onto a
    state the kernel never had -- the depth campaign's first live run emitted
    nine integrity findings in ten minutes, and re-judging every one of its
    programs against its own console showed l2_desynced_at set each time,
    with minimal repros of the flagged paths persisting correctly. The shadow
    replay is what lifts that guard: a tree rebuilt from the kernel's own
    answers keeps the comparison sound past the divergence, and `shadowed`
    says whether it managed. A perturbed image leaves the model describing a
    different filesystem from the one the guest mounted.
    """
    if hung or crashed:
        return False
    if stop_at >= 0:
        return bool(strict_image and shadowed and mism)
    return bool(strict_image and mism)


def _untouched_content_mismatches(console, prog, base_image):
    """Content mismatches for files the program never wrote.

    Two ends. Within one boot, the pre-program md5 walk vs the post-remount
    walk catches the kernel losing a file it listed itself. Against the
    fixture, served vs fixture bytes catches a corrupt image: a mutator's
    flip in a data block is served identically before and after the
    program, so only the fixture comparison can see it. The fixture is also
    what the model parsed, so this is the model-derived expectation, not a
    second opinion. The writable-set exclusion has to be at least every
    STRING variable: a write through a descriptor names its file
    indirectly, so an over-wide exclusion can only miss findings, never
    manufacture one.
    """
    if "[CT0_START]" not in console or "[CT_START]" not in console:
        return []
    pre_ct = parse_md5(console, "[CT0_START]", "[CT0_END]")
    post_ct = parse_md5(console, "[CT_START]", "[CT_END]")
    writable = {"/" + canon(v.as_str() or "") for v in prog.variables
                if v.type == STRING}
    fixture = Reader(base_image) if base_image is not None else None
    mism = []
    for path_, digest in pre_ct.items():
        if path_ in writable or path_ not in post_ct:
            continue
        if post_ct[path_] != digest:
            mism.append(f"content {path_}: {digest[:8]}.. != "
                        f"{post_ct[path_][:8]}..")
            continue
        if fixture is not None:
            try:
                want = hashlib.md5(fixture.read_file(
                    path_.lstrip("/"))).hexdigest()
            except ValueError:
                continue       # not model-readable: no expectation
            if post_ct[path_] != want:
                mism.append(
                    f"fixture {path_}: served {post_ct[path_][:8]}.., "
                    f"fixture has {want[:8]}..")
    return mism


def _ownership_violations(console, prog, trace, ops, base_image,
                          euid_timeline):
    """WRITE-side privilege escalation, from byte facts alone.

    The invariant: a regular file the FIXTURE owns as a non-root uid may only
    change across the round if the trace shows the program successfully
    writing (or truncating) it while the effective uid was privileged for
    that file -- root, or the file's owner. Any other content change is a
    violation.

    Three inputs, none of them a model errno prediction:

      (a) the bytes. The guest's own pre-program md5 walk vs its post-remount
          walk -- the same two ends `_untouched_content_mismatches` uses --
          and, for a file the pre-walk lost, the fixture bytes on the host.
      (b) the owner. Parsed from the fixture image with ext2fmt: a fact about
          the disk, not about the model.
      (c) the exemption. `euid_timeline` is arithmetic on the setresuid calls
          (which uid triple the program asked for at each step), and the
          trace row says whether the kernel answered the write with success.
          Neither consults a permission rule, so a model that predicts every
          errno wrong still yields a correct timeline.

    chmod/chown stay in L2, where the permission rules live: a mode change
    only escalates write privilege if a write followed, and a write is what
    this layer already sees.

    Returns (violations, checked, exempted) so the caller can say how much of
    the image the invariant actually covered -- an invariant that silently
    checked nothing is worse than one that reports its own coverage.
    """
    if "[CT0_START]" not in console or "[CT_START]" not in console:
        return [], 0, 0
    if base_image is None or euid_timeline is None:
        return [], 0, 0
    pre_ct = parse_md5(console, "[CT0_START]", "[CT0_END]")
    post_ct = parse_md5(console, "[CT_START]", "[CT_END]")
    if not post_ct:
        return [], 0, 0

    fixture = Reader(base_image)
    owners = _fixture_owners(fixture, pre_ct, post_ct)

    # Which paths a successful write explains, and at what euid. Every write
    # is recorded, not just the first: each one changes bytes, so each one has
    # to be explainable on its own. First-write-wins would let an early root
    # write mask a later unprivileged one on the same file, which is exactly
    # the shape an escalation attempt takes.
    exempt = _privileged_writes(prog, trace, ops, euid_timeline)

    violations = []
    checked = exempted = 0
    for rel, owner_uid in owners.items():
        if owner_uid == 0:
            continue                # root-owned: the invariant does not apply
        abs_path = "/" + rel
        b = post_ct.get(abs_path)
        if b is None:
            continue                # vanished/never there: the tree check's job
        a = pre_ct.get(abs_path)
        if a is None:
            try:
                a = hashlib.md5(fixture.read_file(rel)).hexdigest()
            except ValueError:
                continue            # not readable on the host: no expectation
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


# Mutators whose bytes-on-disk effect this layer judges. A mode or owner
# change is not a content change: it is L2's business.
_CONTENT_MUTATORS = {"write", "pwrite64", "writev", "pwritev", "ftruncate",
                     "truncate", "fallocate", "sendfile", "copy_file_range",
                     "splice", "copy_file_range"}


def _fixture_owners(fixture, *walks):
    """Relative path -> owner uid, for every file any walk names.

    A path the fixture cannot resolve has no owner fact and is dropped: the
    invariant judges files the image actually holds, not files the guest
    listed.
    """
    owners = {}
    for walk in walks:
        for abs_path in walk:
            rel = abs_path.lstrip("/")
            if not rel or rel in owners:
                continue
            try:
                ino = fixture._ino_of(rel)
            except (ValueError, AttributeError):
                continue
            if ino is None:
                continue
            rec = fixture.L.inode(ino) if fixture.L else None
            if rec is None:
                continue
            owners[rel] = rec[2]        # (off, mode, uid, size, nlink)
    return owners


def _privileged_writes(prog, trace, ops, euid_timeline):
    """rel path -> [euid, ...] at EVERY successful content-mutating op on it.

    A list rather than one value, because a file written twice at two
    different euids has to be excused twice; keeping only the first would let
    a privileged write hide a later unprivileged one.

    The op's target is resolved from the program itself: the path argument
    for a path-taking call, or the file the descriptor the program used was
    opened on. The descriptor map is rebuilt by replaying the opens and
    closes against the trace's own return values, which are kernel facts --
    `r=<fd>` on a successful open -- not predictions.
    """
    fd_map = {0: None, 1: None, 2: None}       # the guest's console stdio
    exempt: dict[str, int] = {}
    for i, sc in enumerate(ops):
        row = trace[i] if i < len(trace) else None
        targets = []
        for slot in range(len(sc.args)):
            p = _path_of_arg(sc, prog, slot)
            if p:
                targets.append(p)
        if not targets and sc.args and sc.args[0].is_variable:
            targets.append(_fd_target(prog, sc, fd_map))
        if sc.name == "openat":
            p = _path_of_arg(sc, prog, 1)
            if row is not None and row["errno"] == 0 and row["ret"] >= 0:
                fd_map[row["ret"]] = p
        elif sc.name == "close":
            if row is not None and row["errno"] == 0:
                fd_map.pop(row["ret"], None)
        if sc.name not in _CONTENT_MUTATORS:
            continue
        if row is None or row["errno"] != 0:
            continue                    # only a successful write changes bytes
        euid = euid_timeline[i] if i < len(euid_timeline) else 0
        for t in targets:
            if t:
                exempt.setdefault(t, []).append(euid)
    return exempt


def _path_of_arg(sc, prog, idx):
    """The relative path a call's idx-th argument names, if it is one."""
    if idx >= len(sc.args):
        return None
    a = sc.args[idx]
    if not a.is_variable or not 0 <= a.index < len(prog.variables):
        return None
    from .program import STRING
    v = prog.variables[a.index]
    if v.type == STRING:
        return canon(v.as_str() or "")
    return None


def _fd_target(prog, sc, fd_map):
    """The path a call's first argument resolves to through the fd table.

    The argument is a descriptor number, carried either as a literal or in a
    variable's bytes. The variable route is the interesting one: the guest's
    executor writes the kernel's return value into the variable, so by the
    time a later read() runs, the bytes hold the descriptor number. A console
    that did not come from a guest run (a test fixture, a spliced line) may
    still have zeros there, so a variable whose bytes name no live descriptor
    falls through to the table's *most recent* entry rather than guessing.
    """
    a = sc.args[0]
    fd = None
    if a.is_variable:
        if 0 <= a.index < len(prog.variables):
            raw = prog.variables[a.index].value or b"\x00" * 8
            fd = int.from_bytes(raw[:8].ljust(8, b"\x00"), "little",
                                signed=False) & 0xffffffff
    else:
        fd = _s64(a.value)
    got = fd_map.get(fd) if fd is not None else None
    if got is not None:
        return got
    # Fallback: the descriptor most recently opened and still open. The
    # executor's descriptor numbering is monotonically increasing and a
    # program's fd variables hold the numbers it was handed, so when the
    # bytes are stale this is the right file far more often than None is.
    live = [p for p in fd_map.values() if p]
    return live[-1] if live else None


def _s64(v):
    """A syscall argument as the signed 64-bit integer the kernel sees."""
    v &= (1 << 64) - 1
    return v - (1 << 64) if v & (1 << 63) else v


def _read_digests(trace):
    """[(op index, hex digest)] for every read-family line that carried one.

    The executor prints `md5=<32hex>` after a data-returning call that
    returned n>0, hashing the first min(n,256) bytes of the destination. A
    line without it either was refused, returned nothing, or is a
    scatter-gather call whose layout the executor does not walk -- all three
    are "no content evidence", and the caller skips them rather than
    guessing.
    """
    out = []
    for i, row in enumerate(trace):
        if not row:
            continue
        m = row.get("md5")
        if m:
            out.append((i, m))
    return out


# The read-family calls whose console line carries a digest, with the
# argument slot holding the destination pointer (mirrors read_dst_slot in
# oracle/sysexec.c).
READ_FAMILY = {"read", "pread64", "readv", "preadv", "preadv2",
               "getxattr", "lgetxattr", "fgetxattr",
               "listxattr", "llistxattr", "flistxattr"}


def _priv_read_violations(console, prog, trace, ops, base_image,
                          euid_timeline):
    """READ-side privilege escalation, from the bytes themselves.

    The write-side invariant (`_ownership_violations`) compares what a file
    holds before and after. This is its mirror for reads: what left the
    kernel is what the executor's `md5=` printed, so a read that should have
    been denied -- or that happened while the program was running as someone
    who has no business reading that file -- is visible without any model
    prediction.

    Three facts, none of them a predicted errno:

      (a) the bytes: `md5=` on the [SX i] line, computed by the guest over
          the destination buffer it just filled;
      (b) what the file held: the fixture bytes (Reader) for a file the
          program never wrote, or the model's Expected replay for one it
          did;
      (c) the privilege: `euid_timeline` at that op, plus the file's owner
          from the fixture image.

    A successful read is a violation when the content matches what a
    non-root-owned file held while euid was neither 0 nor the owner, or when
    the bytes do not match what that file held at all (the digest is wrong,
    which is either a read of a different object or a corrupted serve). The
    errno path -- the kernel refused, no data flowed -- is not here: it is
    L2's, and a line with no `md5=` is skipped explicitly.

    Files whose content the model cannot know (indirect blocks, a path the
    fixture parser declines) are skipped and counted, never guessed.
    """
    from .expect import Expected
    digs = _read_digests(trace)
    if not digs or base_image is None or euid_timeline is None:
        return [], 0, 0, 0

    fixture = Reader(base_image)
    exp = Expected(base_image)
    # Which paths the program wrote, and what the model says they held when.
    wrote: dict[str, None] = {}
    fd_path = {0: None, 1: None, 2: None}
    for i, sc in enumerate(ops):
        row = trace[i] if i < len(trace) else None
        if sc.name == "openat" and row and row["errno"] == 0:
            p = _path_of_arg(sc, prog, 1)
            fd_path[row["ret"]] = p
            if p:
                exp.note_open(p)
        elif sc.name == "close" and row and row["errno"] == 0:
            fd_path.pop(row["ret"], None)
        if sc.name in ("write", "pwrite64", "writev", "pwritev",
                       "ftruncate", "truncate", "fallocate"):
            p = _write_target(sc, prog, fd_path)
            if p is None:
                continue
            wrote[p] = None
            if sc.name in ("ftruncate", "truncate"):
                if row and row["errno"] == 0:
                    exp.note_truncate(p, _int_arg(sc, 1))
            elif row and row["errno"] == 0:
                exp.note_write(p, _buffer_arg(prog, sc, 1), 0)

    violations = []
    checked = matched = unknown = 0
    # fd -> relative path, advanced as the ops run. Built from the trace's
    # OWN return values (`r=<fd>` on a successful open), which are kernel
    # facts, not from the program's variable bytes: the guest writes the
    # descriptor back into the variable, but a caller-supplied console need
    # not have gone through the guest, and the variable's bytes are then
    # whatever the program builder left there.
    fd_path = {0: None, 1: None, 2: None}
    for i, sc in enumerate(ops):
        row = trace[i] if i < len(trace) else None
        if sc.name == "openat" and row is not None and row["errno"] == 0 \
                and row["ret"] >= 0:
            fd_path[row["ret"]] = _path_of_arg(sc, prog, 1)
        elif sc.name == "close" and row is not None and row["errno"] == 0:
            fd_path.pop(row["ret"], None)
    for i, digest in digs:
        sc = ops[i]
        row = trace[i]
        if row["errno"] != 0:
            continue                       # refused: L2's business
        path = _read_target(sc, prog, fd_path)
        if path is None:
            unknown += 1                   # cannot name the object: skip
            continue
        n = row["ret"]
        if n > 256:
            n = 256
        euid = euid_timeline[i] if i < len(euid_timeline) else 0
        owner = _owner_of(fixture, path)
        if owner is None:
            unknown += 1
            continue
        checked += 1
        # The bytes a read hands back start at the file's current position.
        # The model tracks that only for files it knows the fd arithmetic
        # of; for a fixture-known file on a fresh fd the read starts at 0,
        # so the comparison is against the first min(n,256) fixture bytes.
        if path in wrote:
            want = exp.digest(path)
        else:
            try:
                want = hashlib.md5(fixture.read_file(path)[:n]).hexdigest()
            except ValueError:
                unknown += 1
                continue
        if want is None:
            unknown += 1
            continue
        if want != digest:
            violations.append(
                f"privread /{path}: read md5 {digest[:8]}.. but the file "
                f"held {want[:8]}.. at offset 0")
            continue
        matched += 1
        # The privilege gate. Two shapes, and both matter:
        #   * a non-root-owned file read at an euid that is neither root nor
        #     the owner -- the write-side invariant's mirror;
        #   * a root-owned file read at any non-root euid, which is the case
        #     the mode bits were there to prevent (0600 on a root-owned file
        #     means exactly "nobody but root").
        if owner != 0 and euid != 0 and euid != owner:
            violations.append(
                f"privread /{path}: owner uid {owner}, read at euid {euid} "
                f"returned the file's bytes ({digest[:8]}..)")
        elif owner == 0 and euid != 0:
            violations.append(
                f"privread /{path}: root-owned file read at euid {euid} "
                f"returned its bytes ({digest[:8]}..)")
    return violations, checked, matched, unknown


def _owner_of(fixture, rel):
    """The owner uid of a fixture path, or None when it cannot be resolved."""
    try:
        ino = fixture._ino_of(rel)
    except (ValueError, AttributeError):
        return None
    rec = fixture.L.inode(ino) if fixture.L else None
    return None if rec is None else rec[2]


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


def _write_target(sc, prog, fd_path):
    """The path a mutating op addresses: its path argument or its fd's file."""
    for slot in range(len(sc.args)):
        p = _path_of_arg(sc, prog, slot)
        if p:
            return p
    return _fd_target(prog, sc, fd_path)


def _read_target(sc, prog, fd_path):
    """The path a read-family op addresses, the same way the executor does.

    A path-taking read (getxattr/lgetxattr/listxattr/llistxattr) names its
    object in an argument; a descriptor-taking one (read/pread64/fgetxattr/
    flistxattr) names it through the fd table the caller already advanced
    through the ops.
    """
    for slot in range(len(sc.args)):
        p = _path_of_arg(sc, prog, slot)
        if p:
            return p
    return _fd_target(prog, sc, fd_path)


def _written_readback_mismatches(console, ops, trace, prog, base_image):
    """Content mismatches for files the program DID write.

    Did the bytes the program wrote actually reach the disk? The model
    replays the program's write effects onto the pre-image
    (expect.Expected), the guest's own post-remount md5sum walk supplies
    what the kernel serves, and the two digests must agree. This is the
    check that catches a write the kernel acknowledged and then dropped:
    the size is right (the tree check passes), the bytes are not.

    The descriptor walk mirrors the guest's executor: a call's return value
    is stored into the variable ret_index names before anything else runs,
    so a write(fd) names its file through the fd openat left behind.
    """
    if "[CT_START]" not in console or base_image is None:
        return []
    from .expect import Expected, buffer_of
    from .program import STRING as _STRING
    exp = Expected(base_image)
    post_ct = parse_md5(console, "[CT_START]", "[CT_END]")
    fdmap = {}          # fd number -> absolute path
    pos = {}            # fd number -> model's file position
    wrote = set()
    varval = [int.from_bytes(v.value or b"", "little")
              for v in prog.variables]
    for i, sc in enumerate(ops):
        row = trace[i]
        if row is None:
            break
        name = sc.name
        ok = row["errno"] == 0
        if ok and sc.ret_index >= 0 and sc.ret_index < len(varval):
            varval[sc.ret_index] = row["ret"]
        if name == "openat" and ok:
            pth = None
            if len(sc.args) > 1 and sc.args[1].is_variable:
                j = sc.args[1].index
                if 0 <= j < len(prog.variables) \
                        and prog.variables[j].type == _STRING:
                    pth = "/" + (prog.variables[j].as_str() or "").lstrip("/")
            fdno = row["ret"]
            if pth is not None and fdno >= 0:
                fdmap[fdno] = pth
                pos[fdno] = 0
                # O_TRUNC empties the file at open, before any write:
                # a rewrite that shrinks the file keeps the old tail in
                # the expectation otherwise, and the served bytes then
                # differ from a fiction we wrote ourselves.
                flags = sc.args[2].value if len(sc.args) > 2 \
                    and not sc.args[2].is_variable else 0
                if flags & 0o1000:            # O_TRUNC
                    exp.note_truncate(pth, 0)
                exp.note_open(pth)
        elif name in ("close",) and ok:
            fdno = varval[sc.args[0].index] \
                if sc.args and sc.args[0].is_variable \
                and 0 <= sc.args[0].index < len(varval) else None
            fdmap.pop(fdno, None)
            pos.pop(fdno, None)
        elif name in ("write", "writev", "pwrite64", "pwritev") and ok:
            fdno = varval[sc.args[0].index] \
                if sc.args and sc.args[0].is_variable \
                and 0 <= sc.args[0].index < len(varval) else None
            pth = fdmap.get(fdno)
            if pth is None:
                continue
            off = 0
            if name in ("pwrite64", "pwritev") and len(sc.args) > 3:
                a = sc.args[3]
                off = (a.value - (1 << 64) if getattr(a, "value", 0) >= (1 << 63)
                       else getattr(a, "value", 0)) if not a.is_variable else 0
            buf = buffer_of(prog, sc.args[1]) if len(sc.args) > 1 else b""
            n = row["ret"]
            if name == "write" and 0 < n <= len(buf):
                exp.note_write(pth, buf[:n], pos.get(fdno, 0) + off)
                pos[fdno] = pos.get(fdno, 0) + n
                wrote.add(pth)
    mism = []
    for pth in sorted(wrote):
        d = exp.digest(pth)
        if d is None:
            continue
        got = post_ct.get(pth)
        if got is None:
            continue       # file vanished: the tree check owns that
        if got != d:
            mism.append(
                f"readback {pth}: served {got[:8]}.., model says {d[:8]}..")
    return mism


def _leak_findings(pre_image, post_image):
    """L4 findings for a judgeable round, [] otherwise.

    leak-sb only: the post image's superblock tally against its own bitmap
    walk is self-consistent evidence -- a kernel that allocates without
    freeing leaves the bit set while the tally moves elsewhere, and nothing
    a legitimate round does produces that disagreement. leak-bmp stays out
    of the automatic stream on purpose: a round that legitimately leaves
    files behind shrinks the bitmaps too, and telling that from a leak
    needs the trace's structural delta, which only the caller has. See
    leak.check_leak for the raw pair.

    The pre image must itself reconcile before anything is reported: a
    fixture whose tally and bitmaps already disagree was damaged before the
    guest ever ran, and reporting that would blame the kernel for the
    fuzzer's own poke.
    """
    if pre_image is None or post_image is None:
        return []
    from . import leak, leakcheck
    pre_sb = leakcheck.sb_counters(pre_image)
    if pre_sb is None or pre_sb != leakcheck.bitmap_counters(pre_image):
        return []
    out = []
    for f in leak.check_leak(pre_image, post_image):
        if f["kind"] != "leak-sb":
            continue
        sb, bm = f["sb"], f["bm"]
        out.append({
            "kind": "leak", "layer": "L4",
            "dedup": f"leak-sb:{bm[0] - sb[0]}/{bm[1] - sb[1]}",
            "detail": f["detail"]})
    return out

# Calls whose effect is a persistent attribute of an inode rather than a
# descriptor or a return value. A divergence in one of these desyncs the
# model from the kernel even when the model believed it changed nothing --
# see the note at the `moved` computation below.
ATTRIBUTE_MUTATORS = frozenset({
    "fchmod", "fchmodat", "fchmodat2", "chmod",
    "fchown", "fchownat", "lchown", "chown",
    "utimensat", "futimesat", "utimes", "utime",
    "truncate", "ftruncate", "fallocate",
    "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
    "fremovexattr",
})


def parse_sx(console: str, n_ops: int) -> list[dict | None]:
    """Per-syscall {name, ret, errno} from the executor's own trace."""
    out: list[dict | None] = [None] * n_ops
    for m in SX_RE.finditer(console):
        i = int(m.group(1))
        if 0 <= i < n_ops:
            out[i] = {"name": m.group(2), "ret": int(m.group(3)),
                      "errno": int(m.group(4)),
                      "md5": m.group(5)}
    return out


def executor_reached_end(console: str) -> bool:
    """True when the executor ran to completion rather than dying partway.

    Without this a crash mid-program looks like "every later syscall returned
    nothing", and the oracle has to guess whether that is the finding or just
    the end of the log. `[SXEND]` is printed after the last syscall and before
    teardown, so its absence is a real signal and its presence is a promise
    that the op list was executed in full.
    """
    return "[SXEND]" in console


def parse_ls(console: str, begin: str = "[LS_START]", end: str = "[LS_END]") -> dict:
    """Parse `ls -laR` between two markers into {path: (mode, uid, size)}."""
    out = {}
    if begin not in console:
        return out
    body = console.split(begin, 1)[1].split(end, 1)[0]
    cwd = "/"
    for line in body.splitlines():
        line = line.rstrip()
        if line.endswith(":"):
            d = line[:-1].strip()
            if d in ("/mnt", "/mnt/"):
                cwd = "/"
            elif d.startswith("/mnt/"):
                cwd = "/" + d[len("/mnt/"):].strip("/")
            else:
                cwd = "/"
            continue
        if " -> " in line:
            line = line.split(" -> ", 1)[0]
        m = re.match(
            r"([-bcdlps])[rwxstST-]{9}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+.*?\s(\S+)$",
            line)
        if not m:
            continue
        typ, size, name = m.group(1), int(m.group(2)), m.group(3)
        if name in (".", ".."):
            continue
        # The full set, not just the three shapes the seed image is built from:
        # a fifo shows up as "p" and a device as "c"/"b", and a parser that
        # does not know those letters returns the raw character as the type.
        # L3 then compares it against a real type name and calls the node a
        # mismatch, or fails to match it at all and reports the guest's own
        # file as "extra".
        tmap = {"-": "file", "d": "dir", "l": "symlink", "p": "fifo",
                "c": "chr", "b": "blk", "s": "sock"}
        out[(cwd.rstrip("/") + "/" + name).replace("//", "/")] = {
            "type": tmap.get(typ, typ), "size": size}
    return out


L3_SIZE_TOLERANCE = 512  # one block; anything larger hides wrong-length writes


def parse_md5(console: str, begin: str, end: str) -> dict:
    """Parse `md5sum` output between two markers into {abs_path: hex}.

    `find -exec md5sum` prints one line per regular file,
        <32 hex>  /mnt/d1/x
    with two spaces separating the digest from a path that may itself
    contain spaces, so the split is on the first run of whitespace and the
    path is whatever remains, verbatim. Paths are normalised to the same
    absolute form parse_ls produces (mount point stripped), so the two
    views of the same file can be joined on a key.
    """
    out = {}
    if begin not in console:
        return out
    body = console.split(begin, 1)[1].split(end, 1)[0]
    for line in body.splitlines():
        line = line.strip()
        if not line or len(line) < 34 or line[32] != " ":
            continue
        digest, path = line[:32], line[33:].lstrip()
        if not path.startswith("/mnt"):
            continue
        rel = path[len("/mnt"):].rstrip() or "/"
        out[("/" + rel).replace("//", "/")] = digest.lower()
    return out


def check(console: str, ops, model_replay, strict_image: bool,
          dur: float | None = None, timeout_s: int | None = None,
          timed_out: bool = False, base_image: bytes | None = None,
          post_image: bytes | None = None,
          crash_state=None) -> dict:
    """Returns findings + per-op verdicts.

    strict_image: True when the guest mounted a filesystem the symbolic model
    read in full. Only then is L2 (per-op errno) and the model-derived half of
    L3 sound -- on a perturbed image the model and the guest are working from
    the same damaged bytes, so any structure the parser declines to model
    becomes a divergence we manufactured. A perturbed round still gets L1 and
    the kernel-view preservation check.

    timed_out: `timeout` had to kill QEMU, i.e. the guest hung. Its serial log
    is truncated mid-op-list, so every unreached op is skipped below, and the
    L3 dump reflects a filesystem that was never unmounted. dur/timeout_s are
    the wall-clock backstop for when that exit code is unavailable.
    """
    findings = []
    crashed = False
    for sig in PANIC_SIGNS:
        if sig in console:
            crashed = True
            key, detail = panic_signature(console, sig)
            findings.append({"kind": "crash", "layer": "L1",
                             "dedup": key, "detail": detail})
            break

    hung = bool(timed_out)
    if hung:
        findings.append({
            "kind": "hang", "layer": "L1", "dedup": "hang:timeout",
            "detail": (f"guest did not finish before the "
                       f"{config.BOOT_TIMEOUT_S}s QEMU timeout (killed after "
                       f"{dur:.1f}s); boot was cut mid-op-list, so the L2 tail "
                       f"and the L3 remount dump are discarded for this round")})
    elif dur is not None and timeout_s and dur >= timeout_s + config.BOOT_TIMEOUT_GRACE_S:
        # Wall-clock backstop for the case where the exit code was lost (e.g.
        # the shell wrapper was replaced). Kept as a fallback, not the primary
        # signal, because a real timeout lands at timeout_s + teardown, well
        # inside any margin wide enough to avoid false positives.
        hung = True
        findings.append({
            "kind": "hang", "layer": "L1", "dedup": "hang:timeout",
            "detail": (f"guest ran {dur:.1f}s, past the "
                       f"{timeout_s + config.BOOT_TIMEOUT_GRACE_S}s ceiling; "
                       f"L2 tail and L3 result discarded for this round")})

    prog = ops
    ops = ops.syscalls
    trace = parse_sx(console, len(ops))
    enabled = model_replay.enabled
    stateful = model_replay.stateful
    exp = model_replay.expects
    n_matrix = 0
    # L2 is only sound when the filesystem going in is one the symbolic model
    # fully understands. The model builds its tree by parsing the same image
    # the guest mounts, and a perturbed image can contain structures the parser
    # declines to model (a directory block whose rec_len does not validate, a
    # redirected block pointer). The model then silently drops a subtree the
    # kernel still sees, and every op touching it is reported as a divergence
    # we caused ourselves. Those rounds keep L1 and the preservation check
    # below, both of which do not consult the model.
    stop_at = -1           # first divergence that moved the filesystem
    if strict_image:
        for i, sc in enumerate(ops):
            row = trace[i]
            if row is None:
                break       # executor died before this call; nothing to judge
            if stop_at >= 0:
                break       # the model is no longer describing the kernel
            if not enabled[i]:
                continue    # no model for this syscall, so no claim to judge
            if row["errno"] == E_NOSYS:
                # Asterinas does not implement this call. That is a gap, not
                # a wrong answer, and calling it a divergence would report
                # every unimplemented syscall in the vocabulary on every round.
                continue
            want = exp[i]
            if row["errno"] == want:
                continue
            moved = stateful[i] if i < len(stateful) else True
            # `stateful` says whether the MODEL mutated its own state. That is
            # not the same question as whether the kernel did, and on a
            # divergent call the two answers come apart: ext2's chmod applies
            # the new mode with no ownership check, so the model records EPERM
            # and leaves its tree alone while the kernel goes ahead and
            # changes the inode. The fingerprint -- which only the model
            # updates -- sees nothing, so `moved` is false and every later op
            # is judged against a filesystem state that no longer exists.
            #
            # So: a call that *can* change a persistent attribute and did
            # diverge desyncs the two worlds regardless of what the model
            # thought it did. Reporting the first divergence and stopping is
            # strictly more informative than reporting a cascade of our own
            # making on top of it.
            if sc.name in ATTRIBUTE_MUTATORS:
                moved = True
            kind = ("permission" if want == E_PERM or row["errno"] == E_PERM
                    else "errno")
            findings.append({
                "kind": kind, "layer": "L2",
                "dedup": f"{sc.name}:{want}:{row['errno']}",
                "detail": (f"op{i} {sc.name} expect errno={want} "
                           f"got errno={row['errno']} (r={row['ret']})"
                           + ("  [model state differs from here on]"
                              if moved else ""))})
            n_matrix += 1
            if moved:
                # This call moved the tree, the descriptor table or the uid the
                # model believes in, so the model and the kernel are now on
                # different states. Every prediction after this point is
                # arithmetic on a fiction; keep the first divergence and drop
                # the rest rather than reporting a cascade of our own making.
                stop_at = i

    real = parse_ls(console)

    # Kernel-view preservation, sound on any fixture: compare the guest's own
    # pre-op listing (LS0) with its post-remount listing (LS), minus the paths
    # the op list itself declares destructive. Neither side consults the
    # symbolic model, so a perturbed image cannot manufacture a divergence the
    # way the parser could: on a fixture whose /lost+found dirent was crossed,
    # the parser swore the path existed while the kernel dropped it at mount,
    # and that disagreement used to be reported as a finding.
    lost = []
    if not hung and not crashed and "[LS0_START]" in console and "[LS_START]" in console:
        pre = parse_ls(console, "[LS0_START]", "[LS0_END]")
        # Every path the program names at all is excluded from the check.
        # That is a much wider exclusion than the old one -- a verb-keyed op
        # list had a source and a target, a syscall program names a dozen
        # strings of which most are never acted on -- and that is the right
        # trade. The check exists to catch "the kernel dropped a directory the
        # guest itself listed before the program ran", and a name the program
        # never mentions cannot explain any disappearance. It also cannot
        # manufacture a finding.
        touched = {"/" + canon(v.as_str() or "") for v in prog.variables
                   if v.type == STRING}
        for p, node in pre.items():
            if p == "/" or p in touched:
                continue
            if p not in real:
                lost.append(f"vanished {p}")
            elif real[p]["type"] != node["type"]:
                lost.append(f"retyped {p}: {real[p]['type']} != {node['type']}")
    if lost:
        findings.append({
            "kind": "integrity", "layer": "L3",
            "dedup": "preserved:" + _digest(lost),
            "detail": (f"{len(lost)} path(s) the kernel itself listed before "
                       f"the program ran are gone or retyped after the remount, "
                       f"and no string variable names them: "
                       + "; ".join(lost[:6])
                       + ("; ..." if len(lost) > 6 else ""))})

    # L3 read-back: file contents, not just the tree. The listing above can
    # only say a path exists and how long it is, so a write that landed in
    # the wrong block -- or a mutator's byte flip that survived the sync --
    # reads as "persisted fine" to every check so far. The pre-op md5 walk
    # and the post-remount md5 walk give the kernel's own before/after view
    # of every regular file's bytes.
    #
    # Sound on any fixture, model-free in the same way the preservation
    # check is: paths the program did not successfully write to must carry
    # byte-identical contents across the program. A file the program did
    # write is excluded (its bytes are expected to differ); a file that
    # disappeared is the tree check's job, not this one.
    content_mism = []
    if not hung and not crashed:
        content_mism.extend(_untouched_content_mismatches(console, prog,
                                                          base_image))
    if content_mism:
        findings.append({
            "kind": "integrity", "layer": "L3",
            "dedup": "content:" + _digest(content_mism),
            "detail": (f"{len(content_mism)} file(s) the program never wrote "
                       f"changed content across the program: "
                       + "; ".join(content_mism[:6])
                       + ("; ..." if len(content_mism) > 6 else ""))})

    # L3, ownership invariant: write-side privilege escalation by pure byte
    # comparison. Runs on the same two md5 walks the half above just used,
    # with no model errno anywhere: the fixture's owner uid, the guest's own
    # before/after bytes, and the euid timeline (arithmetic on setresuid
    # calls). A non-root-owned file whose bytes changed with no privileged
    # enough write in the trace is a finding -- and unlike the half above it
    # does not need the writable-set exclusion, because the exemption is the
    # write itself, not the path being named anywhere in the program.
    #
    # Deliberately NOT gated on strict_image: the fixture bytes and the
    # guest's own walks are facts either way, and a round the model could
    # not parse is exactly the round where this check still holds. The
    # existing desync gates (hung/crashed) still apply -- a boot that never
    # reached umount has no trustworthy post-walk.
    if not hung and not crashed:
        priv, n_checked, n_exempt = _ownership_violations(
            console, prog, trace, ops, base_image,
            getattr(model_replay, "euid_timeline", None))
        if priv:
            findings.append({
                "kind": "priv-escalation", "layer": "L3",
                "dedup": "priv:" + _digest(priv),
                "detail": (f"{len(priv)} file(s) owned by a non-root uid "
                           f"changed content without a write the trace "
                           f"explains at euid 0 or the owner: "
                           + "; ".join(priv[:6])
                           + ("; ..." if len(priv) > 6 else ""))})

    # L3 read-back, written half: did the bytes the program wrote actually
    # reach the disk? See _written_readback_mismatches. The strict-image
    # guard matches the errno matrix: on a perturbed image the model parsed
    # different bytes from the ones the guest mounted, so its write
    # expectation is fiction. Entries that begin "readback " are split out
    # from content_mism so each half keeps its own finding and dedup key.
    if not hung and not crashed and strict_image:
        content_mism.extend(_written_readback_mismatches(
            console, ops, trace, prog, base_image))
    rb = [m for m in content_mism if m.startswith("readback ")]
    if rb:
        findings.append({
            "kind": "integrity", "layer": "L3",
            "dedup": "readback:" + _digest(rb),
            "detail": (f"{len(rb)} written file(s) whose bytes "
                       f"the kernel served after the remount differ from "
                       f"what the model's own write bookkeeping says: "
                       + "; ".join(rb[:6])
                       + ("; ..." if len(rb) > 6 else ""))})

    # L3, read-side privilege escalation: the mirror of the ownership
    # invariant above, for bytes that LEFT the kernel. The executor's
    # `md5=` on a read's [SX i] line is the evidence; the fixture says what
    # the file held; the euid timeline says who was reading. The errno path
    # (the kernel refused, no data flowed) is not here -- that is L2 -- and a
    # line with no digest is skipped explicitly.
    if not hung and not crashed:
        rd, n_checked, n_matched, n_unknown = _priv_read_violations(
            console, prog, trace, ops, base_image,
            getattr(model_replay, "euid_timeline", None))
        if rd:
            findings.append({
                "kind": "priv-read", "layer": "L3",
                "dedup": "privread:" + _digest(rd),
                "detail": (f"{len(rd)} read(s) returned content the "
                           f"program had no business reading: "
                           + "; ".join(rd[:6])
                           + ("; ..." if len(rd) > 6 else ""))})

    # L4, disk-resource leak: run only on rounds the oracle can judge (no
    # hang, no crash, strict image) with both images in hand.
    if not hung and not crashed and strict_image:
        findings.extend(_leak_findings(base_image, post_image))

    # L5, crash-consistency (Hydra/SymC3): only rounds that were actually
    # cut mid-flight carry a synced snapshot worth judging. A clean round's
    # remount already proved persistence in L3, and classify() against an
    # uncut image would just re-derive L3's answer. The crash_state arrives
    # from the replay; post_image is the cut image itself.
    if (crash_state is not None and not hung and not crashed
            and strict_image and post_image is not None):
        from .crashcase import classify
        report = classify(post_image, crash_state, model_replay.final_tree)
        for v in report.get("violations", []):
            findings.append({
                "kind": "crashcase", "layer": "L5",
                "dedup": "crashcase:" + v["kind"] + ":" + v.get("path", ""),
                "detail": v.get("kind", "?") + " " + v.get("path", "")
                          + (": " + v["detail"] if v.get("detail") else "")})

    # L3: persistence/integrity — compare the remounted tree with the tree
    # the program should have produced. Two sources for "should": the model's
    # own replay when it never desynced from the kernel, and, past a
    # divergence, the shadow replay -- a tree rebuilt from the kernel's own
    # answers, which keeps the comparison sound where the model's would be
    # fiction. When even the shadow cannot interpret the program the
    # comparison stays silent. The model's tree is keyed *relative* to the
    # mount point ("" is the mount point itself, which is how the generator
    # and the image parser both speak about paths) while parse_ls keys from
    # the ls listing root, so both sides are lifted to absolute before they
    # are compared. Skipping this is not cosmetic: it reports every path in
    # the image as missing and every path the guest listed as extra.
    want_tree: dict | None
    shadowed = False
    if stop_at >= 0:
        sh = shadow_tree(prog, model_replay.base, trace)
        if sh is None:
            want_tree = None
        else:
            want_tree = {("/" + k if k else "/"): v
                         for k, v in sh.nodes.items()}
            shadowed = True
    else:
        want_tree = {("/" + k if k else "/"): v
                     for k, v in model_replay.final_tree.items()}
    mism = []
    for p, node in (want_tree or {}).items():
        if p == "/":
            continue
        if p not in real:
            mism.append(f"missing {p}")
            continue
        r = real[p]
        if r["type"] != node["type"]:
            mism.append(f"type {p}: {r['type']} != {node['type']}")
        elif node["type"] == "file" and abs(r["size"] - node["size"]) > L3_SIZE_TOLERANCE:
            mism.append(f"size {p}: {r['size']} != {node['size']}")
    for p in real:
        if want_tree is not None and p not in want_tree \
                and p not in ("/", "/lost+found", "/mnt", "/mnt/lost+found"):
            mism.append(f"extra {p}")

    # A hung or crashed boot never reached umount/sync, so the remounted dump
    # describes a dirty filesystem rather than a divergent one -- and in the
    # crash case it usually describes no dump at all, so every path in the
    # image reads as "missing". Report the L1 hang/crash instead of letting L3
    # misattribute the damage. A crash needs this exactly as much as a hang
    # does: the kernel panicked partway through the op list, which is the same
    # "the boot never finished" situation arriving by a different door.
    l3_skipped = False
    if hung or crashed:
        l3_skipped = True
    elif _integrity_finding_due(hung, crashed, stop_at, strict_image, mism,
                                shadowed):
        # No size gate here: a round that diverges on 40 paths is the most
        # interesting kind, not the kind to drop. Detail is truncated for
        # readability; the full count is kept.
        findings.append({"kind": "integrity", "layer": "L3",
                         "dedup": "integrity:" + _digest(mism),
                         "detail": (f"{len(mism)} mismatch(es): "
                                    + "; ".join(mism[:6])
                                    + ("; ..." if len(mism) > 6 else "")),
                         "shadow": shadowed})

    # One finding per dedup key is an invariant of this function, not a
    # convention: a duplicated block (the L5 layer was wired in twice at one
    # point) reports every violation twice and inflates any count taken off
    # findings.
    #
    # Collapse instead of asserting, because a duplicate here is a legitimate
    # outcome and used to abort campaigns. Two identical calls in one program
    # reach the same code with the same arguments, so they produce the same
    # `name:want:got` key -- the L2 rule that stops after a state-moving
    # divergence does not fire for a pure reader, so a program that calls
    # `sendfile` twice on the same descriptor reports the same divergence
    # twice. That is one bug seen twice, and a run that crashed on it lost the
    # whole campaign: `AssertionError: duplicate finding: sendfile:0:14` at
    # round 12 of a two-hour run.
    #
    # The merge keeps the FIRST occurrence (its detail names the earliest op
    # that hit it, which is the one to reproduce) and counts the rest in
    # `occurrences`, so nothing that read findings as "how many violations"
    # silently changes meaning.
    by_dedup = {}
    merged = []
    for f in findings:
        prev = by_dedup.get(f["dedup"])
        if prev is None:
            by_dedup[f["dedup"]] = f
            merged.append(f)
        else:
            prev["occurrences"] = prev.get("occurrences", 1) + 1
    findings = merged

    return {"findings": findings, "matrix_divergences": n_matrix,
            "integrity_mismatches": len(mism) + len(content_mism),
            "l2_skipped": not strict_image,
            "l2_desynced_at": stop_at if stop_at >= 0 else None,
            "executed_all": executor_reached_end(console),
            "ops_executed": sum(1 for r in trace if r is not None),
            "ops_total": len(ops),
            "hung": hung, "crashed": crashed, "l3_skipped": l3_skipped}
