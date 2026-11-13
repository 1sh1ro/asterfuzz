"""The filesystem tree the model replays against, and one descriptor."""

from .errors import E_LOOP, E_NOENT, MAX_SYMLINK_HOPS
from .paths import canon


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
             "xattrs": {}}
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
        """
        cur, seen, hops = canon(p), set(), 0
        while True:
            if not follow_final:
                return cur
            n = self.nodes.get(cur)
            if n is None or n["type"] != "symlink":
                return cur
            if cur in seen or hops >= MAX_SYMLINK_HOPS:
                return cur
            seen.add(cur)
            cur = canon(n["target"])
            hops += 1

    def parent_of(self, p):
        p = canon(p)
        return p.rsplit("/", 1)[0] if "/" in p else ""

    def name_of(self, p):
        p = canon(p)
        return p.rsplit("/", 1)[-1] if "/" in p else p

    def copy(self) -> "Tree":
        t = Tree()
        t.nodes = {k: dict(v) for k, v in self.nodes.items()}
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
