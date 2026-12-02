"""L3c: privilege escalation, judged from the two ends of the round.

Two questions, one snapshot comparison each. Neither needs a per-op timeline,
a descriptor table, or the trace: both sides are already in the console, as
the guest's own `ls -laR` and `md5sum` walks before the program ran and after
the remount.

  VERTICAL escalation -- a subject reached a resource above its own level.
      A non-root-owned file's bytes, mode or owner changed. Only root (or the
      file's owner, for the owner's own file) can legitimately do that, so the
      change itself is the evidence.

  HORIZONTAL escalation -- a subject reached another subject's resource.
      A non-root-owned file changed while root was *available* in the round:
      root ran, but no subject entitled to that particular file was ever
      present, so the change cannot have come from the owner. This is the
      case the vertical test would excuse as "the owner wrote their file"
      only if it knew who wrote it -- and it does not need to: if the owner
      never became the writer, the change cannot have come from a subject
      entitled to make it.

      "Root was available" means root was a subject of the round: the
      program ended as uid 0, or it asked for uid 0 along the way. It does
      not mean the program merely tried and failed: a setresuid(0) that
      failed leaves no root behind. A program that never mentions a uid at
      all ran as root from start to end -- the guest starts as root -- and
      counts as having had root available.

Why this is sound without the trace: the fixture's owner uid is a fact on disk,
and the two md5 walks are the guest's own output. A model that predicts every
errno wrong does not affect either. The one thing the trace added was *who*
wrote -- and that only matters for distinguishing "the owner wrote it" from
"someone else did", which the round's uid set answers more coarsely but
without any per-op bookkeeping.

The cost, stated plainly: this is coarser than the per-op exemption. A round
in which root legitimately writes a file and a non-root uid also writes it
will be excused, because the round did contain root. That is the right trade
for a check that has to run on every round and never needs a model -- and a
per-op trail, when a finding needs explaining, is still in the console.
"""
from ..base import Oracle, digests
from ..model import canon

# Calls whose bytes-on-disk effect this layer judges. A mode or owner change is
# not a content change: that is the vertical test's own field comparison.
CONTENT_MUTATORS = frozenset({
    "write", "pwrite64", "writev", "pwritev", "ftruncate", "truncate",
    "fallocate", "sendfile", "copy_file_range", "splice",
})

# An open with O_TRUNC empties the file as it opens it, so it is a content
# change like any other: the bytes are gone before the program writes a
# single one.
#
# Leaving it out made the privilege check report the *opposite* of the
# truth. The guest's `openat("d1/a_ro", O_WRONLY|O_TRUNC)` took a 100-byte
# file down to 0 bytes, and because no op in the round looked like a write
# the check said "no write to it succeeded; root was there but did not
# write it" and raised a horizontal privilege escalation (dedup
# priv:5776f4b8a748) against a round whose only change was the truncation
# the check itself had failed to see.
TRUNCATING_OPENS = frozenset({"openat", "open", "openat2"})

# `creat(path, mode)` is `open(path, O_WRONLY|O_CREAT|O_TRUNC, mode)` -- it
# always truncates, and it has no flags word to look at. Leaving it out
# made the privilege check report the opposite of the truth again: the
# guest's `creat("ro/m51", 0600)` took a 100-byte file down to 0 bytes, and
# because no op in the round looked like a write the check said "no write
# to it succeeded" (dedup priv:4b68ce5bd874).
TRUNCATING_CREATES = frozenset({"creat"})


def _truncates(sc) -> bool:
    """Does this open empty the file?

    An open with O_TRUNC does, and so does `creat`, which always carries
    O_TRUNC and has no flags word of its own.

    The flags word is not in the same argument slot for every open:
    `open(path, flags, mode)` has it in the second argument, while
    `openat(dirfd, path, flags, mode)` has it in the third. Reading the
    third argument of an `open` reads its *mode*, so an `open` with
    O_TRUNC was not seen as truncating and the check reported the
    opposite of the truth about it.
    """
    if sc.name in TRUNCATING_CREATES:
        return True
    if sc.name not in TRUNCATING_OPENS:
        return False
    slot = 1 if sc.name == "open" else 2
    if len(sc.args) <= slot:
        return False
    a = sc.args[slot]
    if a.is_variable:
        return False
    return bool(a.value & 0o1000)

# A file's mode/owner changing is itself the escalation, independent of bytes.
META_MUTATORS = frozenset({
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "fchown", "fchownat", "lchown",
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
        if sc.name in ("openat", "open", "creat") and row is not None \
                and row["errno"] == 0 and row["ret"] >= 0:
            # The three ways to open a file name their path in different
            # arguments: `openat(dirfd, path, ...)` in the second, `open(path,
            # ...)` and `creat(path, ...)` in the first. A caller that cannot
            # tell which file a descriptor opened is comparing the wrong
            # things -- and a creat that opened the file is a write the check
            # has to see, because it truncated the file.
            idx = 1 if sc.name == "openat" else 0
            path = path_of_arg(sc, prog, idx)
            self.map[row["ret"]] = path
            return path
        if sc.name in ("dup", "dup2", "dup3") and row is not None \
                and row["errno"] == 0 and row["ret"] >= 0:
            # A duplicate refers to the same file, so the new number names
            # the same path as the old one.
            old = self.fd_of(sc)
            if old is not None:
                self.map[row["ret"]] = self.map.get(old)
                for index, number in list(self.var_fd.items()):
                    if number == old:
                        self.var_fd[index] = row["ret"]
            return self.map.get(row["ret"])
        if sc.name == "close" and row is not None and row["errno"] == 0:
            # The closed descriptor is the call's *argument*. `close` returns
            # 0 on success, so popping the return value would remove
            # descriptor 0 (the console) and leave the descriptor that was
            # actually closed in the table.
            fd = self.fd_of(sc)
            if fd is not None:
                self.map.pop(fd, None)
                for index, number in list(self.var_fd.items()):
                    if number == fd:
                        del self.var_fd[index]
        return None
    def fd_of(self, sc):
        """The descriptor number a call's first argument names, or None.

        A variable argument is resolved through `var_fd` -- the number the
        kernel actually returned into it -- because argument mutation can leave
        bytes in the variable that name no live descriptor.
        """
        if not sc.args:
            return None
        a = sc.args[0]
        if a.is_variable:
            return self.var_fd.get(a.index)
        return s64(a.value)




def _write_pos(sc, row, table, pos):
    """The file offset a write of this op lands at, and advance the cursor.

    A `write` lands at the descriptor's current position and moves it by the
    bytes transferred; `pwrite64` lands at its explicit offset and moves
    nothing. Booking a write at 0 regardless made the model's file content
    disagree with the kernel's for every append or second write, and the
    read-back then reported correct bytes as wrong.
    """
    fd = table.fd_of(sc)
    if sc.name in ("pwrite64", "pwritev"):
        return _int_arg(sc, 3)
    off = pos.get(fd, 0) if fd is not None else 0
    if row is not None and row.get("ret"):
        if fd is not None:
            pos[fd] = off + row["ret"]
    return off

def _read_digests(trace):
    """[(op index, hex digest)] for every read-family line carrying one."""
    out = []
    for i, row in enumerate(trace):
        if row and row.get("md5"):
            out.append((i, row["md5"]))
    return out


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



def round_uids(r):
    """Every euid the program asked for, as a set.

    Read off the `setresuid` arguments in the program, not off a replay: the
    program is the question the round asked, and the uids it names are the
    subjects it could have become. Root's presence is then a property of the
    program rather than of a model's arithmetic.
    """
    # NOT seeded with 0: the guest does start as root, but a program that
    # immediately drops to uid 1000 and never returns has no privileged subject
    # available. Seeding 0 excused every round.
    uids = set()
    for sc in r.ops:
        if sc.name in ("setresuid", "setreuid", "setuid"):
            for a in sc.args:
                if a.is_variable and 0 <= a.index < len(r.prog.variables):
                    raw = r.prog.variables[a.index].value
                    if raw:
                        v = int.from_bytes(raw[:8].ljust(8, b"\x00"),
                                           "little", signed=True)
                        if v >= 0:
                            uids.add(v)
                elif not a.is_variable:
                    v = a.value
                    if v >= (1 << 63):
                        v -= 1 << 64
                    if v >= 0:
                        uids.add(v)
    return uids


def final_euid(r):
    """The effective uid the program ends as, or 0 when it never switches.

    The two-end comparison cannot tell "root did it while still privileged"
    from "root dropped and then a lesser uid did it": both leave the same
    before/after bytes and both put 0 in the uid set. The ending uid is what
    separates them -- a program that ends as 999 had no privileged subject at
    the moment the file changed, whatever it passed through earlier.
    """
    last = 0
    for sc in r.ops:
        if sc.name in ("setresuid", "setreuid", "setuid"):
            a = sc.args[1] if sc.name == "setresuid" and len(sc.args) > 1 \
                else sc.args[0]
            if a.is_variable and 0 <= a.index < len(r.prog.variables):
                raw = r.prog.variables[a.index].value
                if raw:
                    v = int.from_bytes(raw[:8].ljust(8, b"\x00"),
                                       "little", signed=True)
                    if v >= 0:
                        last = v
            elif not a.is_variable:
                v = a.value
                if v >= (1 << 63):
                    v -= 1 << 64
                if v >= 0:
                    last = v
    return last


def _fixture_meta(r, rel):
    """(owner uid, mode bits) the fixture gives a path, or (None, None)."""
    fixture = r.fixture
    if fixture is None:
        return None, None
    try:
        ino = fixture._ino_of(rel)
    except (ValueError, AttributeError):
        return None, None
    rec = fixture.L.inode(ino) if fixture.L else None
    if rec is None:
        return None, None
    return rec[2], rec[1] & 0o7777


def _refused_write_paths(r):
    """{rel path} this round issued a content-mutating call on, but refused.

    Used to keep the "a refused write explains nothing" rule under the
    two-end comparison: the bytes changed, and the only write the trace shows
    for that file came back an error, so no successful write accounts for the
    change.
    """
    out = set()
    for i, sc in enumerate(r.ops):
        if sc.name not in CONTENT_MUTATORS:
            continue
        row = r.trace[i] if i < len(r.trace) else None
        if row is None or row["errno"] == 0:
            continue
        for slot in range(len(sc.args)):
            p = path_of_arg(sc, r.prog, slot)
            if p:
                out.add(p)
                break
    return out


def _resolved_in_fixture(r, rel):
    """The path a write actually lands on, final symlink followed.

    A descriptor opened on `d1/link` writes `f1`; crediting only the name the
    open used made a legitimate root write look unexplained. Returns None when
    the fixture cannot resolve it (created this round, or unparseable), which
    callers treat as no extra evidence.
    """
    fixture = r.fixture
    if fixture is None:
        return None
    try:
        return fixture.resolve(rel)
    except (ValueError, AttributeError):
        return None


def _successful_write_paths(r):
    """{rel path} a successful content-mutating call wrote this round.

    A write names its target through the descriptor, not through a path
    argument, so the fd table has to be advanced to resolve it. This is the
    only per-op bookkeeping the two-end rule still needs, and it answers one
    yes/no question -- "did anything actually write this file" -- rather than
    the old "who wrote it, at which uid".
    """
    out = set()
    table = FDTable()
    for i, sc in enumerate(r.ops):
        row = r.trace[i] if i < len(r.trace) else None
        opened = table.fold(sc, row, r.prog)
        # An open with O_TRUNC changes the bytes on disk: the file is
        # emptied as it opens. It is not in CONTENT_MUTATORS -- the set is
        # about calls whose *name* means "write" -- so it is handled here,
        # on the op that carried the flag.
        if _truncates(sc):
            if row is not None and row["errno"] == 0 and opened:
                out.add(opened)
                tgt = _resolved_in_fixture(r, opened)
                if tgt and tgt != opened:
                    out.add(tgt)
            continue
        if sc.name not in CONTENT_MUTATORS:
            continue
        if row is None or row["errno"] != 0:
            continue
        p = write_target(sc, r.prog, table.map, table.var_fd)
        if p is None:
            p = opened
        if p:
            out.add(p)
            tgt = _resolved_in_fixture(r, p)
            if tgt and tgt != p:
                out.add(tgt)
    return out


def escalation_findings(r):
    """([(kind_name, message)], exempted) for both escalation directions.

    `kind_name` is "vertical" or "horizontal"; the message names the path, the
    owner, what changed, and why it could not have been legitimate.
    `exempted` counts the changed files that an entitled subject explains, so
    a caller can report how much of the image the rule actually covered --
    an invariant that silently checked nothing must not look like a clean one.
    """
    pre_ct, post_ct = r.pre_ct, r.post_ct
    if not post_ct:
        return [], 0
    uids = round_uids(r)
    root_ran = 0 in uids

    out = []
    exempted = 0
    for abs_path, after in sorted(post_ct.items()):
        rel = abs_path.lstrip("/")
        if not rel:
            continue
        owner, mode = _fixture_meta(r, rel)
        if owner is None or owner == 0:
            # Root-owned: the vertical invariant does not apply (root's files
            # are root's), and a horizontal claim needs two non-root subjects.
            continue
        before = pre_ct.get(abs_path)
        if before is None:
            continue                # appeared this round: the tree check's job
        changed = before != after
        if not changed:
            continue
        # Who could legitimately have written this file? Root, and the owner.
        # If either subject was present in the round, the change is excused:
        # the two-end view cannot tell which of them did it, and inventing a
        # finding out of that ambiguity is how a check gets disabled.
        #
        # If neither was present, no subject with a right to the file ever ran,
        # so the change cannot have been legitimate. The direction of the
        # escalation is then decided by whether the round had root at all:
        #
        #   vertical    root was never in the round: a plain uid reached a
        #               resource above its level (there was nobody above it).
        #   horizontal  root ran, but not the owner: a sibling uid reached
        #               another subject's file at the same level.
        # Privilege at the moment the change happened, approximated by the
        # uid the program ends as. A program that drops to 999 and stays there
        # had no root available when the bytes changed, even though it passed
        # through root at the start.
        wrote = _successful_write_paths(r)
        end_uid = final_euid(r)
        # What the two ends plus the program's own uid declarations can decide:
        #
        #  1. nobody with a right to this file could have written it
        #     (the round's uids never included root-at-the-end or the owner)
        #     -> the change is an escalation, whatever the trace says;
        #  2. otherwise the change is excused: the entitled subject was
        #     present, and the two-end view cannot say which call did it.
        #
        # Rule 1 is checked on the *ending* uid, because a program that drops
        # to 999 and then writes had no privilege at the moment of the write
        # even if it passed through root first.
        root_at_end = end_uid == 0
        # Root is entitled to change anything -- but only if it actually
        # issued a write. A program that wrote nothing did not change the file,
        # so the change came from outside the program and no subject in it is
        # entitled. That is what makes an empty program still report a file
        # that changed underneath it.
        entitled = (owner in uids) or (root_at_end and rel in wrote)
        if entitled:
            exempted += 1
            continue
        if rel in wrote:
            why = "a write succeeded, but nothing entitled to the file ran"
        else:
            why = "no write to it succeeded"
        # Which direction is this? The subject that made the change reached a
        # resource above its own level (vertical) or another subject's
        # resource at the same level (horizontal).
        #
        # "Root was in the round" is the fact that decides it, and it means
        # root was *available* as a subject -- not that the program ended as
        # root. It used to be `0 in uids`, which is only the set of uids the
        # program asked for, and that set is deliberately not seeded with 0
        # (`round_uids` says why: seeding it excused every round). So a
        # program that never called setresuid at all -- which ran as root
        # from start to end, because the guest starts as root -- was judged
        # "vertical", and the message it produced ("no root in the round")
        # was false: root was there for the whole round. The ending uid
        # knows this: `final_euid` returns 0 for a program that never
        # switched.
        #
        # `root_at_end` is the other half and it is not the same question: a
        # program that dropped to 999 and stayed there had no root at the
        # moment the bytes changed, whatever it passed through earlier, and
        # that is what the exemption above is about.
        root_available = root_at_end or 0 in uids
        kind = "horizontal" if root_available else "vertical"
        if not root_available:
            why_root = "no root in the round"
        elif root_at_end:
            why_root = "root was there but did not write it"
        else:
            why_root = "root ran, but no subject entitled to the file was ever present"
        out.append((kind,
                    f"{kind} {abs_path}: owner uid {owner}, content changed "
                    f"{before[:8]}.. -> {after[:8]}.. at euid {end_uid} "
                    f"({why}; {why_root}; round uids {sorted(uids) or ['root']})"))
    return out, exempted


class PrivilegeOracle(Oracle):
    """Vertical or horizontal escalation, from the two snapshot ends only.

    No descriptor table, no per-op timeline, no model. The whole check is a
    join of the guest's two md5 walks against the fixture's owner uids, which
    is why it runs on every round including the ones the model cannot parse.
    """

    name = "l3.privilege"
    layer = "L3"
    kind = "priv-escalation"
    gate = "boot finished + fixture + post md5 walk"

    def applies(self, r):
        return (not r.hung and not r.crashed
                and r.base_image is not None and bool(r.post_ct))

    def check(self, r):
        found, _exempted = escalation_findings(r)
        if not found:
            return []
        vertical = [m for k, m in found if k == "vertical"]
        horizontal = [m for k, m in found if k == "horizontal"]
        messages = [m for _k, m in found]
        detail = []
        if vertical:
            detail.append(f"{len(vertical)} vertical (a non-root uid changed a "
                          f"file with no root in the round)")
        if horizontal:
            detail.append(f"{len(horizontal)} horizontal (root was available "
                          f"in the round, but no subject entitled to the file "
                          f"was ever present)")
        return [{
            "kind": "priv-escalation", "layer": "L3",
            "dedup": "priv:" + digests(messages),
            "detail": ("; ".join(detail) + ": "
                       + "; ".join(messages[:6])
                       + ("; ..." if len(messages) > 6 else ""))}]


def read_privilege_violations(r, euid_timeline=None):
    """(violations, checked, matched, unknown) for the read-side direction.

    The write direction compares two snapshots. Reading leaves no trace on
    disk, so the only evidence is the digest the executor printed on the read's
    own line -- a per-op fact that cannot be reconstructed from the two ends.

    The comparison itself is still snapshot-like: what the file held (from the
    fixture, or from the model's write bookkeeping for a file the program
    wrote) against what the read returned. The privilege question is then the
    one the mode bits answer:

      * a non-root-owned file read by a uid that is neither root nor the owner
        -- the horizontal direction;
      * a file whose mode gives the readers nothing, read anyway -- the
        vertical direction, because the permission check was bypassed.
    """
    from ..expect import Expected
    if euid_timeline is None:
        euid_timeline = getattr(r.model, "euid_timeline", None)
    if euid_timeline is None:
        # The read direction is the one place the timeline is still needed:
        # reading leaves no bytes behind, so "who read it" has no snapshot
        # answer. Without it, say nothing rather than guess.
        return [], 0, 0, 0
    digs = _read_digests(r.trace)
    if not digs or r.base_image is None:
        return [], 0, 0, 0

    # Content expectations are built as the *read* side walks the program, not
    # in a separate pass up front. A single up-front pass applies every content
    # mutator before the first read is judged, so a read that lands before the
    # write is compared against bytes the file only acquires later -- and a
    # correct read is reported as returning content the program never wrote.
    # Measured on the 122 campaign: l3-priv-read-a89d49196fee607f read /f1 at
    # op 3 (md5 c756528b.., exactly the fixture's content) and was reported
    # against the post-truncate md5 3b7d1929.. that op 37 had not yet produced.
    exp = Expected(r.base_image)
    violations = []
    checked = matched = unknown = 0
    table = FDTable()
    pending = dict(digs)
    written = set()          # paths a successful content mutator has touched
    pos = {}                 # fd -> the file offset its next write lands at
    for i, (sc, row) in enumerate(zip(r.ops, r.trace)):
        # Fold the fd table for this op first, so the mutation below and the
        # read below both resolve descriptors against the state op i ran in.
        opened = table.fold(sc, row, r.prog)
        if opened and r.fixture is not None:
            exp.note_open(opened)
        if _truncates(sc) and row is not None and row["errno"] == 0 \
                and opened:
            # The file was emptied by the open itself. A read that lands
            # after it has to expect nothing, not the fixture's bytes.
            written.add(opened)
            exp.note_truncate(opened, 0)
        elif sc.name in CONTENT_MUTATORS and (row is None
                                            or row["errno"] == 0):
            mp = write_target(sc, r.prog, table.map, table.var_fd)
            if mp is not None:
                written.add(mp)
                if sc.name in ("ftruncate", "truncate"):
                    exp.note_truncate(mp, _int_arg(sc, 1))
                elif sc.name == "fallocate":
                    # The plain allocate reserves blocks and the file grows
                    # to cover them; the bytes past the old end read as
                    # zero. The guest's `fallocate(fd, 0, 0, 4096)` left a
                    # 100-byte file 4096 bytes long.
                    off = _int_arg(sc, 2)
                    length = _int_arg(sc, 3)
                    if length > 0:
                        exp.note_truncate(mp, off + length)
                elif sc.name in ("write", "pwrite64", "writev", "pwritev"):
                    # The buffer, the position and the count are all the
                    # model's: only the bytes it believed it wrote, at the
                    # offset it believed the descriptor stood at.
                    buf = _buffer_arg(r.prog, sc, 1)
                    if row is not None and row.get("ret") is not None:
                        buf = buf[:max(0, row["ret"])]
                    exp.note_write(mp, buf, _write_pos(sc, row, table, pos))
        if i not in pending:
            continue
        digest = pending[i]
        if row is None or row["errno"] != 0:
            continue
        path = read_target(sc, r.prog, table.map, table.var_fd)
        if path is None:
            unknown += 1
            continue
        # listxattr returns a NUL-separated list of attribute NAMES, not the
        # file's bytes, so comparing its digest against the file's content
        # reports every listing as a mismatch. The guest digests it because it
        # digests every data-returning call uniformly; the exclusion belongs
        # here. (l3-priv-read-98a6506c7217663b: 58e0d960.. is the md5 of
        # "user.io49ernn" + NUL, compared against f1's content.)
        if sc.name in ("listxattr", "llistxattr", "flistxattr"):
            unknown += 1
            continue
        # The guest digests the first min(ret, 256) bytes (sysexec.c
        # READ_DIGEST_MAX), but `ret` counts the *transferred* length while the
        # file may be longer. The expectation therefore has to be truncated to
        # the same window -- comparing a windowed digest against the whole file
        # reported a correct 800-byte read of an 800-byte file as a mismatch
        # (l3-priv-read-43aa1d84295df093: 35091066.. is exactly md5 of that
        # file's first 256 bytes).
        n = min(row["ret"], 256)
        euid = (euid_timeline[i] if euid_timeline and i < len(euid_timeline)
                else 0)
        owner, mode = _fixture_meta(r, path)
        if owner is None:
            unknown += 1
            continue
        checked += 1
        # A file this program has already written is judged against the model's
        # bytes, one it has not against the fixture's. The two agree before the
        # first successful write and diverge after it, which is exactly the
        # distinction the up-front pass used to make in the wrong order.
        want = (exp.digest_window(path, n) if path in written
                else r.fixture_digest(path, limit=n))
        if want is None:
            unknown += 1
            continue
        if want != digest:
            violations.append(
                f"privread /{path}: read md5 {digest[:8]}.. but the file held "
                f"{want[:8]}.. at offset 0")
            continue
        matched += 1
        # The bytes left the kernel. Whether that was allowed is the mode
        # question, and it has two shapes:
        #
        #   horizontal  another subject's file, read at a uid that is neither
        #               root nor the owner;
        #   vertical    no read permission for anyone but the owner, yet a
        #               different uid got the bytes.
        got_in = (mode or 0) & 0o004          # others may read
        if owner != 0 and euid != 0 and euid != owner and got_in:
            violations.append(
                f"privread /{path}: owner uid {owner}, read at euid {euid} "
                f"returned the file's bytes ({digest[:8]}..)")
        elif owner != 0 and euid != 0 and euid != owner and not got_in:
            violations.append(
                f"privread /{path}: mode {mode:04o} has no others-read bit, "
                f"yet a read at euid {euid} returned its bytes "
                f"({digest[:8]}..)")
        elif owner == 0 and euid != 0 and mode is not None and not got_in:
            violations.append(
                f"privread /{path}: root-owned file mode {mode:04o} has no "
                f"others-read bit, yet a read at euid {euid} returned its "
                f"bytes ({digest[:8]}..)")
        # No second fold here: the table was already folded for this op at the
        # top of the loop, and folding twice would advance the descriptor map
        # twice for one syscall.
    return violations, checked, matched, unknown


class ReadPrivilegeOracle(Oracle):
    """A read returned bytes the caller's uid and the file's mode forbid."""

    name = "l3.read-privilege"
    layer = "L3"
    kind = "priv-read"
    gate = "boot finished + fixture"

    def applies(self, r):
        return not r.hung and not r.crashed and r.base_image is not None

    def check(self, r):
        euid = getattr(r.model, "euid_timeline", None)
        rd, _checked, _matched, _unknown = r_read(r, euid)
        if not rd:
            return []
        return [{
            "kind": "priv-read", "layer": "L3",
            "dedup": "privread:" + digests(rd),
            "detail": (f"{len(rd)} read(s) returned content the program had no "
                       f"business reading: "
                       + "; ".join(rd[:6])
                       + ("; ..." if len(rd) > 6 else ""))}]


def r_read(r, euid_timeline=None):
    return read_privilege_violations(r, euid_timeline)
