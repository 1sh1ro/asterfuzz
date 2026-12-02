"""L3h: does O_DIRECT serve the same bytes as a buffered read of the same file?

Both reads are the kernel's own answers and need no model: the same path,
the same offset and the same byte count must come back identical whichever
way the descriptor was opened. The exFAT driver computes an O_DIRECT
block's physical address as `cluster_id * cluster_size` instead of
`cluster_to_off(cluster_id)`, so a file whose clusters do not start at the
head of the heap serves bytes from somewhere else on disk. A buffered read
of the same range goes through the page cache and is correct, so the two
answers differ -- and that disagreement is the finding, with no expectation
about what the right bytes are.

The executor digests the first `min(ret, 256)` bytes of every read it can
name a destination for. A comparison therefore covers that window only, and
a short read is compared at the length the shorter side returned.

Two reads only speak about the same bytes if nothing changed the file
between them. A program that writes to the file -- or truncates it, or
renames something over it -- makes the two digests differ for a reason that
has nothing to do with the kernel serving the wrong bytes, and reporting that
as a kernel disagreement is a false positive of the worst kind: it blames the
kernel for the program's own write. So a range is compared only when the
file was not touched between the two reads.
"""
from ..base import Oracle, digests
from .l3_privilege import (CONTENT_MUTATORS, FDTable, _int_arg, path_of_arg,
                           write_target)

O_DIRECT = 0o40000
DIGEST_MAX = 256
# Only these hand back file bytes and are digested by the executor; readv and
# the preadv family are not digested, so a comparison against them would be
# against nothing.
BUFFERED_READS = ("read", "pread64")


def read_observations(r):
    """[(op index, path, offset, length, digest, direct, version)] for reads.

    `offset` is where the read started: a `pread64` says so, a `read` uses the
    descriptor's cursor which this advances the way the kernel does. The
    opening flags decide `direct` and come from the `openat` that produced the
    descriptor -- not from the trace, which does not record them.

    `version` counts the content-mutating calls that touched this path before
    the read. Two reads of the same range may be compared only when their
    versions agree: if the program wrote the file in between, the two digests
    differ because the file changed, not because the kernel served different
    bytes for the same request.
    """
    table = FDTable()
    direct = {}                 # fd number -> opened with O_DIRECT
    cursor = {}                 # fd number -> next `read` offset
    version = {}                # path -> content-mutating calls seen so far
    out = []
    for i, (sc, row) in enumerate(zip(r.ops, r.trace)):
        opened = table.fold(sc, row, r.prog)
        if (sc.name in CONTENT_MUTATORS and row is not None
                and row.get("errno") == 0):
            # A successful write, truncate or splice changed the bytes of
            # some file. Bump that file's version so a later read of it is
            # not compared against a read from before the change.
            #
            # A `write` also moves the file position, so the cursor has to
            # follow it: a `read` after `write(fd, n)` starts at n, not at
            # where the last read left off.
            tgt = write_target(sc, r.prog, table.map, table.var_fd)
            if tgt is None:
                tgt = opened
            if tgt:
                version[tgt] = version.get(tgt, 0) + 1
            if sc.name == "write":
                wfd = table.fd_of(sc)
                if wfd is not None:
                    cursor[wfd] = cursor.get(wfd, 0) + max(0, row["ret"])
            continue
        if opened is not None and sc.name in ("openat", "open") and row is not None:
            # The descriptor is the open's return; `fd_of` reads the dirfd
            # argument for an openat and would name the wrong one. `open`
            # takes its flags in the second argument, `openat` in the third.
            fd = row["ret"]
            flags = _int_arg(sc, 2) if sc.name == "openat" else _int_arg(sc, 1)
            direct[fd] = bool(flags & O_DIRECT)
            cursor[fd] = 0
            continue
        if sc.name in ("dup", "dup2", "dup3") and row is not None:
            # A duplicate shares the file description, so it shares the
            # status flags: a duplicate of an O_DIRECT descriptor is
            # O_DIRECT too. The new number is the call's return.
            old = table.fd_of(sc)
            new = row["ret"]
            if old is not None and new is not None and row.get("errno") == 0:
                direct[new] = direct.get(old, False)
                cursor[new] = cursor.get(old, 0)
            continue
        if sc.name == "lseek" and row is not None:
            # The kernel moves the file position here, so a `read` after an
            # lseek starts somewhere else. Ignoring it would record the read
            # at the wrong offset and compare two different ranges as if
            # they were the same one.
            fd = table.fd_of(sc)
            if fd is not None and row.get("errno") == 0:
                off = row["ret"]
                # SEEK_SET is 0; the other two need the current position,
                # which this tracks, so the arithmetic is done here.
                whence = _int_arg(sc, 2)
                if whence == 0:
                    cursor[fd] = off
                elif whence == 1:
                    cursor[fd] = cursor.get(fd, 0) + off
                elif whence == 2:
                    cursor[fd] = off
            continue
        if sc.name == "close":
            fd = table.fd_of(sc)
            if fd is not None:
                direct.pop(fd, None)
                cursor.pop(fd, None)
            continue
        if (sc.name not in BUFFERED_READS or row is None
                or row["errno"] != 0 or not row.get("md5")):
            continue
        fd = table.fd_of(sc)
        if fd is None:
            continue
        path = table.map.get(fd)
        if path is None:
            continue
        if sc.name == "pread64":
            offset = _int_arg(sc, 3)
        else:
            offset = cursor.get(fd, 0)
        length = min(row["ret"], DIGEST_MAX)
        if length <= 0:
            continue
        out.append((i, path, offset, length, row["md5"],
                    direct.get(fd, False), version.get(path, 0)))
        if sc.name == "read":
            cursor[fd] = offset + row["ret"]
    return out


def read_consistency_mismatches(r):
    """["/x @0+256: buffered .. != O_DIRECT .."] for ranges read both ways."""
    obs = read_observations(r)
    by_key = {}
    for _i, path, offset, length, digest, is_direct, ver in obs:
        by_key.setdefault((path, offset, length),
                          {"buffered": set(), "direct": set()})
        side = by_key[(path, offset, length)]
        # The version says whether the file's bytes were the same when each
        # side read them. A read taken after the program wrote the file is
        # about different bytes than one taken before, so the two are not
        # two answers to the same question.
        side["direct" if is_direct else "buffered"].add((ver, digest))
    mism = []
    for (path, offset, length), sides in sorted(by_key.items()):
        if not sides["buffered"] or not sides["direct"]:
            continue
        # Compare the sides that saw the same bytes. A read taken after the
        # program wrote the file is about different bytes than one taken
        # before, so those two are not answers to the same question and
        # disagreeing about them says nothing about the kernel.
        #
        # A digest is over the whole window it was taken on and cannot be
        # shortened, so only reads that covered the same number of bytes
        # make the same claim. A short read is its own range.
        by_version = {}
        for side_name in ("buffered", "direct"):
            for ver, digest in sides[side_name]:
                by_version.setdefault(ver, {}).setdefault(side_name,
                                                          set()).add(digest)
        for ver in sorted(by_version):
            pair = by_version[ver]
            want = pair.get("buffered", set())
            got = pair.get("direct", set())
            if not want or not got:
                continue
            # The two sides must have no observation in common to disagree.
            # A side that saw the same bytes as the other once agrees with
            # it; a stale extra observation on one side is not a
            # disagreement about the kernel's answer to the same request.
            if want & got:
                continue
            mism.append(f"{path} @{offset}+{length}: buffered "
                        f"{sorted(want)[0][:8]}.. != O_DIRECT "
                        f"{sorted(got)[0][:8]}..")
    return mism


class ReadConsistencyOracle(Oracle):
    """O_DIRECT and a buffered read of the same file range disagree.

    Model-free by construction -- both sides are the kernel's own digests --
    so it is the one content check that speaks on a filesystem the symbolic
    model cannot read (exFAT today). Gated on the boot finishing.
    """

    name = "l3.read-consistency"
    layer = "L3"
    kind = "integrity"
    gate = "boot finished + a range read both buffered and O_DIRECT"

    def applies(self, r):
        return not r.hung and not r.crashed

    def check(self, r):
        mism = read_consistency_mismatches(r)
        if not mism:
            return []
        return [{
            "kind": self.kind, "layer": self.layer,
            "dedup": "readdirect:" + digests(mism),
            "detail": (f"{len(mism)} range(s) where O_DIRECT and a buffered "
                       f"read of the same file disagree: "
                       + "; ".join(mism[:6])
                       + ("; ..." if len(mism) > 6 else ""))}]
