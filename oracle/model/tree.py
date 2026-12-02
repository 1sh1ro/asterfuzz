"""The filesystem tree the model replays against, and one descriptor."""

from .errors import E_LOOP, E_NOENT, MAX_SYMLINK_HOPS
from .paths import canon, norm

# How far the guest's file size may differ from the model's expectation
# before L3 calls it a mismatch.
#
# An expectation the model knows outright -- a `truncate` states the length
# -- is compared exactly: any difference is a bug.
EXACT_SIZE_TOLERANCE = 0

# An expectation the model can only estimate gets a block of slack. One
# byte covers a short write, where the kernel moved fewer bytes than the
# program asked for.
NEAR_EXACT_SIZE_TOLERANCE = 1

# A length the model has no good reason to know -- one inherited from the
# seed image, or one that came from a transfer whose size the model could
# not work out -- gets a whole block.
ESTIMATED_SIZE_TOLERANCE = 512

class Tree:
    """The filesystem the guest mounts, keyed by relative path.

    "" is the mount point, which is the root of the filesystem under test, and
    every path in the tree and in the generator's vocabulary is relative to
    it. "/d1/x" and "d1/x" name the same file and only one of them is a key;
    which one is decided by `canon`, and getting it wrong makes every
    operation ENOENT while the generator reports it as found.
    """
    def __init__(self):
        self.nodes = {"": self._node("dir", mode=0o755, nlink=2)}

    @staticmethod
    def _node(typ, **kw):
        n = {"type": typ, "size": 0, "mode": 0o644, "uid": 0, "gid": 0,
             "nlink": 1, "target": None, "pos": 0, "flags": None,
             "xattrs": {},
             # How far the guest's size may differ from `size` before L3
             # calls it a mismatch.
             #
             # The model's expectation of a file's length is not always
             # equally good. A `truncate` states the length outright, so
             # the expectation is exact and any difference is a bug. A
             # `write` of a known buffer at a known offset states the
             # extent, so it is near-exact -- one byte of slack for a short
             # write. A length inherited from the seed image, or one that
             # came from a transfer whose size the model could not work
             # out, is an estimate, and an estimate gets a block of slack.
             #
             # A single tolerance applied to all three hides a
             # wrong-length write of less than a block, which is a real
             # persistence bug the oracle then never reports.
             "size_tol": ESTIMATED_SIZE_TOLERANCE}
        n.update(kw)
        return n

    def exists(self, p):
        return p in self.nodes

    def is_symlink(self, p) -> bool:
        n = self.nodes.get(canon(p))
        return n is not None and n["type"] == "symlink"

    def resolve(self, p, follow_final=True) -> tuple[dict | None, int]:
        """Follow a symlink chain to (node, errno).

        Chains longer than MAX_SYMLINK_HOPS, and cycles, are ELOOP -- not
        ENOENT. Collapsing both into ENOENT turns every symlink loop into a
        phantom "kernel allowed" finding.

        follow_final=False models the unlink/rmdir/link rule that the final
        component is *not* followed.
        """
        p = canon(p)
        if not follow_final:
            n = self.nodes.get(p)
            return (n, 0) if n is not None else (None, E_NOENT)
        cur, seen, hops = p, set(), 0
        while True:
            if cur in seen or hops >= MAX_SYMLINK_HOPS:
                return None, E_LOOP
            seen.add(cur)
            n = self.nodes.get(cur)
            if n is None:
                return None, E_NOENT
            if n["type"] != "symlink":
                return n, 0
            cur = canon(n["target"])
            hops += 1

    def final_path(self, p, follow_final=True) -> str:
        """Path the kernel would actually act on, symlink chain followed.

        Textual so callers keep operating on real tree keys: creating through
        a dangling symlink must materialise the *target*, and permission
        checks must use the target's parent, not the link's.

        Every component is resolved, not just the last one. The kernel walks
        a path left to right, and an *interior* symlink is followed before
        the rest of the path is walked -- so `d1/link/b`, where `d1/link`
        names a directory, creates the entry inside that directory, and
        `d1/link/../b` applies the `..` to the directory the link named,
        not to `d1`.

        Measured on Linux 5.15, with `d1/link -> /tmp/ddtest/d2/sub`:

            mkdirat(rfd, "d1/link/b")    -> 0, creates /tmp/ddtest/d2/sub/b
            mkdirat(rfd, "d1/link/../b") -> 0, creates /tmp/ddtest/d2/b

        Following only the last component drew ENOTDIR for both: two
        divergences invented by the model, one per spelling.

        A `..` applies to the directory actually reached, so it is resolved
        after the symlink it follows rather than before it. That is why the
        walk cannot start from `canon(p)`: canon collapses `..` lexically,
        which would drop the `..` before the link that gives it its meaning
        has been followed.
        """
        # The components still to walk, and the directory they hang off.
        # A symlink's target replaces the pending components; an absolute
        # target restarts the walk at the root.
        pending = [c for c in norm(p).split("/") if c and c != "."]
        base = ""
        seen, hops = set(), 0
        while pending:
            part = pending.pop(0)
            if part == "..":
                base = self.parent_of(base)
                continue
            nxt = f"{base}/{part}" if base else part
            n = self.nodes.get(nxt)
            if n is None or n["type"] != "symlink":
                base = nxt
                continue
            if not follow_final and not pending:
                # The last component must not be followed: unlink, rmdir and
                # link act on the link itself.
                return nxt
            if nxt in seen or hops >= MAX_SYMLINK_HOPS:
                # A cycle, or a chain longer than the kernel allows. The
                # lookup then finds nothing, which is what ELOOP wants:
                # the point is that no node is claimed to exist here.
                return nxt
            seen.add(nxt)
            hops += 1
            target = n["target"] or ""
            if target.startswith("/"):
                # An absolute target is read from the mount root.
                base = ""
            # A relative target is read from the directory that holds the
            # link: the kernel stores the bytes verbatim, so the bytes are
            # what say where the link points. Measured on Linux: a link at
            # /d1/rel whose target is "target" stores exactly "target", and
            # stat("/d1/rel") then fails with ENOENT because /d1/target is
            # not there.
            #
            # The target's components go back on the front of the pending
            # list, so a `..` in it is applied by the same code that applies
            # a `..` in the original path -- after the link is followed, not
            # before it.
            tparts = [c for c in norm(target).split("/") if c]
            pending = tparts + pending
        return base

    def parent_of(self, p):
        p = canon(p)
        return p.rsplit("/", 1)[0] if "/" in p else ""

    def name_of(self, p):
        p = canon(p)
        return p.rsplit("/", 1)[-1] if "/" in p else p

    def copy(self) -> "Tree":
        t = Tree()
        # The copy has to preserve *which paths share a node*, not just the
        # nodes' contents: a hard link is another name for the same inode,
        # and a chmod through one of those names changes all of them. A
        # per-path copy would break the sharing, and the copy is what the
        # shadow replay and the L3 comparison both work on.
        #
        # So the node is copied once per distinct original, and every path
        # naming it gets that one copy.
        seen: dict[int, dict] = {}
        out: dict[str, dict] = {}
        for k, v in self.nodes.items():
            key = id(v)
            c = seen.get(key)
            if c is None:
                c = dict(v)
                c["xattrs"] = dict(v.get("xattrs") or {})
                seen[key] = c
            out[k] = c
        t.nodes = out
        return t


class Fd:
    """What the model believes about one live descriptor.

    `kind` is "file", "dir" or "char"; `path` is the object it names; `flags`
    is the open mode, which decides EBADF-vs-EISDIR for a misplaced read or
    write. `pos` is the file offset, so lseek changes what a later write does
    to the size L3 compares. `num` is the kernel's descriptor number: the
    guest inherits 0/1/2 for its console -- the live run's `close(0)`
    succeeded where this model said EBADF -- and open(2) hands out the lowest
    free number, which mutated programs then address by literal value.
    """
    __slots__ = ("kind", "path", "flags", "pos", "num")

    def __init__(self, kind, path, flags=0, pos=0, num=-1):
        self.kind = kind
        self.path = path
        self.flags = flags
        self.pos = pos
        self.num = num
