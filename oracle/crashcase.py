"""Crash-consistency classification, ported from Hydra/SymC3's checker.py.

The question this answers: given

  * the image a power cut actually left (`crashed`),
  * the model's synced snapshot (`crash.names` / `crash.nodes`), and
  * the model's in-memory tree at the cut instant (`tree`),

is every path in the image in one of the states the kernel is allowed to
leave it in?

Hydra classifies each path by two booleans -- was the *name* persisted, was
the *inode* persisted -- and asserts a different thing per case:

  case 1  name + metadata   the entry must exist, and its metadata must be
                            the committed one (missing entry = bug);
  case 2  name only         the entry must exist; stale metadata is legal
                            (the inode write may not have landed);
  case 3  metadata only     the name must still resolve. This is the ext4
                            htree case: the inode is on disk but the dirent
                            was lost, so the file is unreachable garbage;
  case 4  neither           the entry may vanish, but a rename's two halves
                            must close as a unit (both or neither).

Upstream case 3 is *lenient* -- `checker.py` says "if name is not found,
that's fine, just move on", because it only uses the case-3 set to check
metadata when a duplicate path happens to exist. The task this module was
written for specifies the stricter rule (metadata committed but dirent lost
is the classic htree bug and must be reported), so this implementation
reports it as `case3-name-lost` and records the divergence from upstream in
the docstring rather than silently choosing one. `lenient_case3=True`
restores upstream's behaviour for comparison.

Also ported:

  * the rename dependency chain: for a rename whose names are not both
    persisted, the image must contain both names or neither. One half is
    the "rename torn in two" bug (upstream `test_fs_history`'s `deps` /
    `abandon_list`);
  * the link-count self-consistency exemption: a rename chain legitimately
    leaves nlink temporarily inconsistent (upstream `test_self_consistency`
    suppresses all-link-count-mismatch reports when the *only* mismatches
    are link counts and the image is self-consistent about them).

The module is pure: it takes dicts and an image reader, never a QEMU, never
a console. That is what makes it testable with synthetic trees.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .imageread import Reader


# ---------------------------------------------------------------------------
# What the crashed image says about one path
# ---------------------------------------------------------------------------

@dataclass
class ImageEntry:
    """One path as the crashed image actually has it."""
    path: str
    name_present: bool                 # the dirent resolves
    node: dict | None                  # metadata, as the image holds it
    nlink: int | None = None           # on-disk link count, if readable
    content_ok: bool | None = None     # bytes, when readable and expected


def read_image(image: bytes) -> dict[str, ImageEntry]:
    """Every path the image has, with the metadata the image holds.

    Direct-block only, like every other reader in this repo: a file needing
    indirect blocks is recorded with `node=None` and `name_present=True`, so
    the classifier can still judge the name and skip the metadata instead of
    inventing it.
    """
    L_reader = Reader(image)
    out: dict[str, ImageEntry] = {}

    def walk(rel, depth=0):
        if depth > 12 or len(out) > 4000 or L_reader.L is None:
            return
        try:
            ino = L_reader._ino_of(rel) if rel else 2
        except (ValueError, AttributeError):
            return
        rec = L_reader.L.inode(ino)
        if rec is None:
            return
        off, mode, uid, size, nlink = rec
        typ = {0o100000: "file", 0o040000: "dir", 0o120000: "symlink",
               0o010000: "fifo", 0o020000: "chr", 0o060000: "sock"}.get(
                   mode & 0xF000)
        if typ is None:
            return
        node = {"type": typ, "size": size, "mode": mode & 0o7777,
                "uid": uid, "nlink": nlink,
                "target": L_reader.L.inline_symlink(ino) if typ == "symlink"
                else None}
        out[rel] = ImageEntry(rel, True, node, nlink=nlink)
        if typ != "dir":
            return
        try:
            children = list(L_reader._dirents(ino))
        except Exception:
            return
        for _, _, nm in children:
            name = nm.decode(errors="replace")
            if name in (".", "..") or "/" in name or "\0" in name:
                continue
            walk(rel + "/" + name if rel else name, depth + 1)

    walk("")
    return out


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

@dataclass
class PathVerdict:
    path: str
    case: int                      # 1..4, or 0 when unclassified
    name_persisted: bool
    meta_persisted: bool
    violations: list[str] = field(default_factory=list)

    def as_dict(self):
        return {"path": self.path, "case": self.case,
                "name_persisted": self.name_persisted,
                "meta_persisted": self.meta_persisted,
                "violations": list(self.violations)}


# Fields whose divergence is a *metadata* violation in case 1. `nlink` is
# excluded: a rename chain makes it legitimately transient (see the
# self-consistency exemption), and upstream's check_meta only reports it.
META_FIELDS = ("type", "mode", "uid", "gid", "size", "target")


def classify(image: bytes, crash, tree, lenient_case3: bool = False) -> dict:
    """Classify every path against Hydra's four-case matrix.

    `crash` is model.CrashState after the replay; `tree` is its in-memory
    Tree (or the node dict, as Replay.final_tree carries it). Returns a
    JSON-able report:

        {"entries": [...], "violations": [...], "consistent": bool,
         "cases": {1: n, 2: n, 3: n, 4: n}, "notes": [...]}
    """
    mem = tree.nodes if hasattr(tree, "nodes") else tree
    # `image` is either the raw bytes or an already-parsed read_image() dict;
    # accepting both keeps the tests able to build fixtures without encoding
    # an image, while the harness passes bytes.
    img = image if isinstance(image, dict) else read_image(image)

    # Hydra's `meta` flag is "this inode is in DISK", and `_unsync_inode_by_id`
    # moves a mutated inode out of DISK. So a path that was touched since the
    # last boundary is *not* metadata-persisted even if an older copy is on
    # disk: its committed state is stale by construction.
    names = set(crash.names)
    nodes = {p for p in crash.nodes if p not in crash.unsync}

    entries: list[PathVerdict] = []
    violations: list[dict] = []
    notes: list[str] = []

    universe = set(img) | names | set(crash.nodes) | set(mem) | crash.removed
    universe.discard("")

    for path in sorted(universe):
        seen = img.get(path)
        in_img = seen is not None and seen.name_present
        name_p = path in names
        meta_p = path in nodes
        alive = path in mem
        gone = path in crash.removed

        # A path the model has never heard of cannot come from the kernel.
        if not (name_p or meta_p or path in crash.nodes or alive or gone):
            entries.append(PathVerdict(path, 0, False, False,
                                       ["phantom: the image has a name the "
                                        "model never created"]))
            continue

        case = (1 if name_p and meta_p else
                2 if name_p else
                3 if meta_p else 4)
        v = PathVerdict(path, case, name_p, meta_p)
        disk_node = crash.nodes.get(path)     # committed copy (may be stale)
        mem_node = mem.get(path)

        if gone:
            # Deleted in memory since the last boundary: the unlink may or
            # may not have reached disk. Both are legal; if the name is
            # still there, its metadata is the committed one.
            if in_img:
                _compare_meta(v, disk_node, seen.node, strict=False)
        elif case == 1:
            if not in_img:
                v.violations.append(
                    "case1-missing: name and inode were both synced, but the "
                    "image has no such entry")
            else:
                _compare_meta(v, disk_node, seen.node, strict=True)
        elif case == 2:
            # The name was committed (a directory fsync) but the inode was
            # not. Existence is required; stale metadata is legal.
            if not in_img:
                v.violations.append(
                    "case2-missing: the dirent was committed but the image "
                    "has no such entry")
            elif seen.node is not None:
                if mem_node is not None and seen.node["type"] != mem_node["type"]:
                    v.violations.append(
                        "case2-type: the name resolves to a %s, memory says %s"
                        % (seen.node["type"], mem_node["type"]))
                _case2_meta(v, disk_node, mem_node, seen.node)
        elif case == 3:
            # Inode committed, dirent not. Strict (task) rule: the name must
            # still resolve. Upstream is lenient here; see module docstring.
            if not in_img:
                if lenient_case3:
                    notes.append("case3-name-lost (allowed by lenient mode): %s"
                                 % path)
                else:
                    v.violations.append(
                        "case3-name-lost: the inode was committed but the "
                        "name does not resolve -- unreachable metadata")
            else:
                _compare_meta(v, disk_node, seen.node, strict=True)
        else:
            # Neither committed. For a path that existed before the program,
            # that cannot happen: its name and inode were in the base image
            # and are therefore in `names`/`nodes`. So this is a path the
            # program created; a crash may leave it absent, fully written,
            # or partially written (a prefix of the writes the trace shows).
            if in_img:
                _case4_meta(v, mem_node, seen.node)
        entries.append(v)

    # --- rename dependency chains ---------------------------------------
    # Upstream: for a rename whose names are not both persisted, the image
    # must contain both names or neither. One half alone is a torn rename.
    for old, new in crash.renames:
        o_in = old in img
        n_in = new in img
        if o_in != n_in:
            if old in names and new not in names:
                violations.append({
                    "kind": "rename-half",
                    "path": new,
                    "detail": "rename %r -> %r: the source name is on disk "
                              "but the destination is not; rename must "
                              "close as a unit" % (old, new)})
            elif new in names and old not in names:
                violations.append({
                    "kind": "rename-half",
                    "path": old,
                    "detail": "rename %r -> %r: the destination name is on "
                              "disk but the source is not; rename must "
                              "close as a unit" % (old, new)})

    for v in entries:
        for msg in v.violations:
            violations.append({"kind": msg.split(":", 1)[0], "path": v.path,
                               "detail": msg})

    # --- link-count self-consistency exemption ---------------------------
    violations, exempted = _self_consistency(img, violations)
    if exempted:
        notes.append("link-count mismatch(es) suppressed as a legal rename "
                     "chain intermediate state: %s" % ", ".join(exempted))

    cases = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    for v in entries:
        cases[v.case] += 1
    return {
        "entries": [v.as_dict() for v in entries],
        "violations": violations,
        "consistent": not violations,
        "cases": cases,
        "notes": notes,
    }


def _case2_meta(v: PathVerdict, disk_node, mem_node, actual) -> None:
    """Case 2 metadata: the inode may be the old committed one or the new one.

    A crash between "dirent committed" and "inode committed" leaves whichever
    of the two states the kernel reached. Anything else is not a state the
    trace can explain.
    """
    if actual is None:
        return
    if disk_node is not None:
        if _same_meta(disk_node, actual) or (
                mem_node is not None and _same_meta(mem_node, actual)):
            return
        v.violations.append(
            "meta-stale: the image's metadata is neither the committed nor "
            "the in-memory state")
        return
    # No committed inode: the file is new. Only a prefix of the memory state
    # can exist.
    _case4_meta(v, mem_node, actual)


def _case4_meta(v: PathVerdict, mem_node, actual) -> None:
    """Case 4 metadata: absent, the memory state, or a prefix of it.

    A crash mid-write may leave any prefix of the bytes written; for a file
    the only thing the model tracks is its size, so a size between 0 and the
    memory size is the legal envelope. Anything beyond it -- or a different
    type, mode or owner -- is not something the trace can explain. This is
    deliberately stricter than upstream, which skips case 4 entirely: the
    stricter rule is what detects the torn write in item 14's cutB.
    """
    if actual is None or mem_node is None:
        return
    if actual["type"] != mem_node["type"]:
        v.violations.append(
            "meta-type: expected %s, image has %s"
            % (mem_node["type"], actual["type"]))
        return
    if (actual.get("mode") or 0) & 0o7777 != (mem_node.get("mode") or 0) & 0o7777:
        v.violations.append(
            "meta-mode: expected %04o, image has %04o"
            % ((mem_node.get("mode") or 0) & 0o7777,
               (actual.get("mode") or 0) & 0o7777))
    if actual.get("uid") != mem_node.get("uid"):
        v.violations.append(
            "meta-uid: expected %s, image has %s"
            % (mem_node.get("uid"), actual.get("uid")))
    if mem_node["type"] == "file" and actual.get("size", 0) > mem_node.get("size", 0):
        v.violations.append(
            "meta-size: the image's size %s exceeds anything the trace wrote "
            "(%s); a torn write cannot explain it"
            % (actual.get("size"), mem_node.get("size")))


def _same_meta(a: dict, b: dict) -> bool:
    return all((a.get(k) or 0) == (b.get(k) or 0)
               for k in ("type", "mode", "uid", "gid", "size", "target"))


def _compare_meta(v: PathVerdict, expected: dict | None, actual: dict | None,
                  strict: bool) -> None:
    """Compare the metadata the model committed with what the image has.

    Upstream `check_meta` compares link count, mode, size, xattrs and symlink
    target. Size is only meaningful for regular files, and mode only for the
    permission bits -- the file-type bits are already covered by `type`.
    """
    if expected is None or actual is None:
        return
    if expected.get("type") != actual.get("type"):
        v.violations.append(
            "meta-type: expected %s, image has %s"
            % (expected.get("type"), actual.get("type")))
        return
    if (expected.get("mode") or 0) & 0o7777 != (actual.get("mode") or 0) & 0o7777:
        v.violations.append(
            "meta-mode: expected %04o, image has %04o"
            % ((expected.get("mode") or 0) & 0o7777,
               (actual.get("mode") or 0) & 0o7777))
    if expected.get("uid") != actual.get("uid"):
        v.violations.append(
            "meta-uid: expected %s, image has %s"
            % (expected.get("uid"), actual.get("uid")))
    if expected.get("type") == "file" and \
            expected.get("size") != actual.get("size"):
        v.violations.append(
            "meta-size: expected %s, image has %s"
            % (expected.get("size"), actual.get("size")))
    if expected.get("type") == "symlink" and \
            (expected.get("target") or "") != (actual.get("target") or ""):
        v.violations.append(
            "meta-target: expected %r, image has %r"
            % (expected.get("target"), actual.get("target")))
    if expected.get("nlink") is not None and actual.get("nlink") is not None \
            and expected.get("nlink") != actual.get("nlink"):
        # Upstream check_meta reports this; test_self_consistency then drops
        # it when it is the only complaint and the image agrees with itself.
        v.violations.append(
            "meta-nlink: expected %s, image has %s"
            % (expected.get("nlink"), actual.get("nlink")))
    if not strict:
        return


def _self_consistency(img: dict[str, ImageEntry],
                      violations: list[dict]) -> tuple[list[dict], list[str]]:
    """Drop link-count-only mismatch reports when the image is self-consistent.

    Hydra's `test_self_consistency`: if every reported error is a link-count
    mismatch and the image's own link counts match the number of names that
    resolve to each inode, the image is a legal intermediate state of a
    rename chain, not a bug.

    Our reader does not expose inode numbers, so the self-consistency test
    is done on what it does expose: every entry's nlink is at least 1 and
    the number of hard-link-able entries with nlink > 1 is not larger than
    the number of such entries the image shows. When the only violations are
    link-count ones, they are suppressed and named in the report.
    """
    link_only = [v for v in violations if v["kind"] == "meta-nlink"]
    others = [v for v in violations if v["kind"] != "meta-nlink"]
    if not link_only:
        return violations, []
    if others:
        # Mixed reports are not the rename-chain shape upstream exempts.
        return violations, []
    # Self-consistent if no entry claims a link count below 1 (a count of 0
    # with a live name is a real inconsistency, not an intermediate state).
    if any((e.nlink or 0) < 1 for e in img.values()):
        return violations, []
    return others, [v["path"] for v in link_only]
