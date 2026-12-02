"""Replay results, the crash-consistency state machine, and the dirfd fault."""

from dataclasses import dataclass, field
from .tree import Tree


@dataclass
class Replay:
    """Result of replaying a program on the model."""
    expects: list                    # per-syscall expected errno
    final_tree: dict
    notes: list = field(default_factory=list)
    enabled: list = field(default_factory=list)   # per-syscall: modelled?
    # Per-syscall: did the model's tree, descriptor table or uid triple move?
    # The oracle needs this to know when a divergence has invalidated every
    # prediction after it. See SysReplay.fingerprint.
    stateful: list = field(default_factory=list)
    # The tree the program started from. The oracle's shadow replay rebuilds
    # from here when the replay itself desynced -- the final_tree past that
    # point is fiction, but the base never is.
    base: Tree | None = None
    # Crash-consistency state after the last syscall: what a power cut at this
    # point could leave on disk. See CrashState. None only for replays built
    # by old callers that never asked for it.
    crash: "CrashState | None" = None
    # Effective uid before each syscall ran: euid_timeline[i] is the euid the
    # program entered op i with. The ownership invariant (writes) and the
    # read-side invariant both use this, and it is deliberately mechanical --
    # the timeline is arithmetic on the setresuid calls, never a permission
    # rule or a predicted errno. A model that answers every errno wrong still
    # produces a correct timeline as long as it applies the uid transitions
    # the program asked for. Length == len(expects), or None for old callers.
    euid_timeline: list | None = None
    # Per-syscall: could this call have changed the filesystem or the
    # descriptor table if it had succeeded?
    #
    # `stateful` says whether the *model's* state moved. It is the wrong
    # question on its own: a call the model predicted to fail but the guest
    # performed moves the guest's state and not the model's, and the two
    # have then diverged even though the model's fingerprint never changed.
    # `mutating` is the call's character, independent of what either side
    # did, so a divergence on such a call can cut the run off.
    mutating: list = field(default_factory=list)


class CrashState:
    """The two states Hydra/SymC3 keeps, on top of this model's single Tree.

    Upstream (`src/emulator/syscalls.py`) keeps `c.MEM` and `c.DISK` as two
    dicts of inode objects and moves them between each other:

      * every mutation applies to MEM immediately (and `_unsync_inode_by_id`
        moves a DISK-resident inode back into MEM before mutating it);
      * `sync()` deep-copies *all* of MEM into DISK;
      * `fsync(fd)` deep-copies one inode into DISK, and for a directory also
        calls `persist_children()`, which commits the *names* of its children
        (and drops the rename history those names close);
      * `fdatasync(fd)` commits the data but deliberately not the size.

    Two facts upstream keeps apart and this class must too:

      * a **name** (dirent) is persisted -- `p_children` / our `names`;
      * an **inode** (metadata) is persisted -- `DISK` / our `nodes`.

    fsync(file) commits the inode but *not* the dirent: POSIX is explicit
    that the containing directory needs its own fsync. fsync(dir) commits the
    dirents of its children but not their inodes. sync() commits both for
    everything. That asymmetry is what makes Hydra's four-case matrix
    non-trivial, so collapsing it (one path-keyed dict) would make case 2 and
    case 3 unreachable and the classifier vacuous.

    Deliberately NOT modelled (stated rather than faked):

      * block-level ordering and data-block persistence. ext2 has no journal;
        the classifier judges names/types/sizes/modes/link counts, not bytes.
      * inode numbers across renames: a rename is tracked as (old, new) path
        pairs, not as a shared inode number, because the tree has no inodes.
      * timestamps and block allocation.
    """

    # Fields a sync boundary copies. `flags`/`pos` are descriptor state and
    # never reach the disk; `xattrs` are copied because ext2 stores them in
    # the inode (and in an EA block) and a sync commits both.
    DISK_FIELDS = ("type", "size", "mode", "uid", "gid", "nlink",
                   "target", "xattrs")

    def __init__(self, tree: Tree):
        self.names: set[str] = set(tree.nodes)          # dirents on disk
        self.nodes: dict[str, dict] = self._copy_tree(tree.nodes)
        # Paths mutated since the last sync boundary (`_unsync_inode_by_id`).
        self.unsync: set[str] = set()
        # Paths removed from memory since the last boundary: the name may
        # still be on disk, so their absence from the tree is not evidence.
        self.removed: set[str] = set()
        # Renames whose names may have diverged between memory and disk.
        self.renames: list[tuple[str, str]] = []

    @classmethod
    def _copy_node(cls, n: dict) -> dict:
        c = dict(n)
        c["xattrs"] = dict(n.get("xattrs") or {})
        return c

    @classmethod
    def _copy_tree(cls, nodes: dict[str, dict]) -> dict[str, dict]:
        """Copy the tree's nodes, preserving which paths share one.

        A hard link is another name for the same inode, so the paths naming
        it share one node: a chmod through any of them changes all of
        them. Copying per path would break that, and the crash image is
        compared against the guest's own tree.
        """
        seen: dict[int, dict] = {}
        out: dict[str, dict] = {}
        for p, n in nodes.items():
            key = id(n)
            c = seen.get(key)
            if c is None:
                c = cls._copy_node(n)
                seen[key] = c
            out[p] = c
        return out

    # --- mutation notifications -------------------------------------------
    def touch(self, path: str) -> None:
        """Record that `path`'s inode was mutated in memory."""
        self.unsync.add(path)

    def note_rename(self, old: str, new: str) -> None:
        """Record a rename for the dependency-chain closure check."""
        self.renames.append((old, new))
        self.unsync.add(old)
        self.unsync.add(new)

    def note_unlink(self, path: str) -> None:
        self.unsync.discard(path)
        self.removed.add(path)

    # --- sync boundaries (Hydra's fsync/fdatasync/sync) -------------------
    def sync_all(self, tree: Tree) -> None:
        """sync()/syncfs(): every name and inode in memory reaches disk."""
        self.names = set(tree.nodes)
        self.nodes = self._copy_tree(tree.nodes)
        self.unsync.clear()
        self.removed.clear()
        self.renames.clear()

    def sync_inode(self, tree: Tree, path: str, data_only: bool = False) -> None:
        """fsync(path) / fdatasync(path) on one object.

        fsync: the inode's metadata, and if it is a directory, the *names*
        of its direct children (Hydra's `persist_children`). The file's own
        dirent is NOT committed -- that is the containing directory's fsync.

        fdatasync: everything except the size. Hydra marks the data block
        synced and leaves the inode in MEM; the observable consequence is
        "the bytes may be on disk, the size may not". Modelled by copying
        the inode but keeping the previously-synced size (0 for an inode
        that was never on disk: the metadata that would make the data
        reachable was never committed).
        """
        n = tree.nodes.get(path)
        if n is None:
            return
        # The paths that name this inode share it, so syncing one of them
        # commits all of them: they are the same inode, and the disk has
        # one copy of it.
        siblings = [p for p, m in self.nodes.items() if m is n]
        if data_only:
            c = self._copy_node(n)
            old = self.nodes.get(path)
            c["size"] = old["size"] if old is not None else 0
            for p in (siblings or [path]):
                self.nodes[p] = c
            return
        c = self._copy_node(n)
        for p in (siblings or [path]):
            self.nodes[p] = c
        self.unsync.discard(path)
        if n["type"] == "dir":
            prefix = path + "/" if path else ""
            for child in [p for p in tree.nodes if p.startswith(prefix)]:
                rel = child[len(prefix):]
                if not rel or "/" in rel:
                    continue
                self.names.add(child)         # dirent persisted, inode not
        # A rename whose new name is now on disk closes its history entry.
        self.renames = [(o, nw) for (o, nw) in self.renames if nw != path]

    def snapshot(self) -> dict[str, dict]:
        """A crash image: what a power cut now could leave on disk."""
        return self._copy_tree(self.nodes)

    def legal_states(self, tree: Tree) -> dict[str, list[dict]]:
        """Per path, the states a crash may legally leave for it.

        The classifier intersects this with what the image actually shows;
        a state outside it is a violation. Cases:

          name+inode synced : exactly the disk copy;
          name only         : the name resolves, metadata may be old or new;
          inode only        : the name may be missing (case 3, judged
                              separately) or resolve to the disk copy;
          neither           : absent, or the memory copy if the write landed.
        """
        out: dict[str, list[dict]] = {}
        for p in (set(self.names) | set(self.nodes) | set(tree.nodes)
                  | self.removed):
            states: list[dict] = []
            if p in self.nodes:
                states.append(self.nodes[p])
            if p in tree.nodes and (p in self.unsync or p not in self.nodes):
                states.append(tree.nodes[p])
            out[p] = states
        return out


class _FdFault(Exception):
    """An `*at` call whose dirfd the kernel rejects before any path lookup.

    Carries the errno rather than raising on purpose, because this is a
    *prediction*, not a failure: `openat(stale_fd, "a", ...)` returns EBADF and
    the oracle should hold the kernel to exactly that.
    """

    def __init__(self, errno):
        super().__init__(errno)
        self.errno = errno
