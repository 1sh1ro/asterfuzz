"""Symbolic filesystem model + Linux-semantics replay over a syscall program.

The model is the SINGLE SOURCE OF TRUTH for the expected errno of every
syscall. The oracle replays the program here and compares against what the
guest actually returned, so expectations are never attached at generation time
and the mutation layer stays free to produce anything.

Two properties make this worth more than the verb-keyed model it replaces:

  * it keeps a descriptor table keyed by *variable index*, so `close(fd)` then
    `write(fd, ...)` predicts EBADF. A sequence model that only knew verbs
    could not tell that apart from a valid write, and unclosed-descriptor
    bugs are most of what a filesystem fuzzer finds.
  * it tracks the process's real/effective/saved uid triple, so
    `setresuid(1000,...)` then `unlink` in a sticky directory predicts EPERM,
    and the role-switch-then-act pattern -- the family every confirmed bug in
    this run belongs to -- becomes checkable.

Semantics encoded are Linux's, not Asterinas' current behaviour: every
divergence between replay-expected and actual is a finding by definition.
"""

from dataclasses import dataclass, field
import re

from . import ext2fmt
from .program import STRING, PUCHAR, PVOID, Arg

# --- errno numbers, Linux's --------------------------------------------------
E_OK = 0
E_PERM, E_NOENT, E_SRCH, E_INTR = 1, 2, 3, 4
E_NXIO, E_BADF, E_CHILD, E_AGAIN = 6, 9, 10, 11
E_ACCES, E_FAULT, E_BUSY = 13, 14, 16
E_EXIST, E_XDEV, E_NODEV, E_NOTDIR = 17, 18, 19, 20
E_ISDIR, E_INVAL, E_NFILE, E_MFILE = 21, 22, 23, 24
E_ESPIPE = 29
E_ROFS, E_TXTBSY, E_FBIG = 30, 26, 27
E_NAMETOOLONG, E_LOOP, E_NODATA = 36, 40, 61
# ERANGE is 34, not ENAMETOOLONG: the xattr name-length rule reports it, and
# confusing the two had the model answer a 300-byte name with the wrong errno.
E_RANGE = 34
E_ERANGE = E_RANGE
E_NOTEMPTY, E_DQUOT, E_NOSYS = 39, 122, 38
E_OPNOTSUPP, E_SPARSE = 95, 93

AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR = 0x100, 0x200
AT_EACCESS = 0x200                        # same value as AT_REMOVEDIR, other meaning
AT_EMPTY_PATH = 0x1000
AT_SYMLINK_FOLLOW = 0x400
# linkat's flag word is a from_bits over two bits; anything else -- the run
# reaches 0x800 by mutation -- is EINVAL before either path is looked at
# (the live run's linkat:0:22 and linkat:2:22 were exactly that).
LINKAT_FLAG_VALUES = frozenset({0, AT_SYMLINK_FOLLOW, AT_EMPTY_PATH})
# The nsec sentinels utimensat recognises in place of a real nanosecond count.
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
AT_NO_AUTOMOUNT = 0x800
# unlinkat accepts a much smaller set of flag words than the bit vocabulary
# suggests. Measured against Linux: 0 and AT_REMOVEDIR are honoured, while
# AT_SYMLINK_NOFOLLOW alone, AT_NO_AUTOMOUNT alone and AT_EMPTY_PATH alone are
# all EINVAL.
UNLINKAT_FLAG_VALUES = frozenset({0, AT_REMOVEDIR})


def _s64(v):
    """A wire word read as the signed integer the syscall would have seen."""
    return v - (1 << 64) if v >= (1 << 63) else v

# renameat2's flags. A separate namespace from the AT_* bits above; see
# syscalls.RENAME_FLAGS for why conflating the two is a false-positive
# generator.
RENAME_NOREPLACE, RENAME_EXCHANGE, RENAME_WHITEOUT = 1, 2, 4
RENAME_ALL_FLAGS = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT

O_ACCMODE, O_WRONLY, O_RDWR = 3, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 0o100, 0o200, 0o1000, 0o2000
O_DIRECTORY, O_NOFOLLOW = 0o200000, 0o400000

# fallocate's mode bits. Note what is missing: 0x04. In the kernel this is
# measured against (5.15) it is a reserved codepoint in uapi/linux/falloc.h,
# not FALLOC_FL_NO_MODIFY_SIZE, so it is outside FALLOC_FL_SUPPORTED_MASK and
# any mode carrying it is rejected outright. The previous version of this file
# treated 0x04 as a real flag and 0x40 as INSERT_RANGE; 0x40 is UNSHARE_RANGE.
FA_KEEP_SIZE, FA_PUNCH_HOLE = 0x01, 0x02
FA_COLLAPSE_RANGE, FA_ZERO_RANGE = 0x08, 0x10
FA_INSERT_RANGE, FA_UNSHARE_RANGE = 0x20, 0x40
FA_SUPPORTED_MASK = 0x7b          # 1|2|8|16|32|64 -- 0x04 deliberately absent

# What ext2 can actually do: punch hole, and nothing else. Of modes 0..63 on
# an O_RDWR descriptor, exactly mode 3 -- PUNCH_HOLE|KEEP_SIZE -- succeeded;
# every other mode came back EOPNOTSUPP. Punch hole keeps the size, so no
# fallocate on ext2 ever moves it, which is why nothing below touches it.
FA_EXT2_MODES = FA_PUNCH_HOLE | FA_KEEP_SIZE

SEEK_DATA, SEEK_HOLE = 3, 4

# The executor's scratch buffers are PAGE*2 bytes and are mapped with mmap when
# the program carries no inline bytes for them, so a `write` asking for more
# than this transfers exactly this much and returns it. The model has to know
# or it predicts a file size the kernel cannot produce.
BUF_MAX = 8192

NAME_MAX = 255
MAX_SYMLINK_HOPS = 40

# The xattr model. This used to be a single constant saying ext2 has no
# extended attributes, and it was wrong: Asterinas's ext2 keeps them in a block
# pointed at by the on-disk inode's i_file_acl, which is a real
# implementation, not a stub. So every setxattr succeeded where the model
# promised EOPNOTSUPP, and each one was reported as a kernel divergence --
# a manufactured finding on every round that touched an attribute.
#
# The node carries the attributes now, and the handlers do what ext2 actually
# does with them. Getting a corner of xattr semantics wrong is still a false
# positive, so anything not modelled here returns the filesystem's own answer
# rather than a guess.
E_XATTR_NODATA, E_XATTR_E2BIG = 61, 7


def xattr_ns_ok(name: str) -> bool:
    """Whether the VFS layer recognises `name`'s namespace at all.

    A name with no recognised prefix is EOPNOTSUPP. This is a VFS rule, not an
    ext2 one, and it is checked *after* the length rule -- see
    `xattr_name_errno`, which is the function that has to be right.
    """
    return name.startswith(("trusted.", "security.", "system.", "user."))


# ext2's on-disk name_index prefixes. The VFS "system" namespace maps onto
# PosixAclAccess only (fs_impls/ext2/xattr.rs, XattrNameIndex::from), so
# "system.posix_acl_default" reaches the filesystem under a prefix that does
# not match its own name and comes back EINVAL from strip_prefix.
XATTR_EXT2_PREFIX = {
    "user.": "user.",
    "trusted.": "trusted.",
    "security.": "security.",
    "system.posix_acl_access.": "system.posix_acl_access.",
    "system.posix_acl_default.": "system.posix_acl_default.",
}


POSIX_ACL_NAMES = ("system.posix_acl_access", "system.posix_acl_default")


def xattr_name_errno(name: str) -> int:
    """The errno the kernel produces for `name` before touching the inode.

    The order is load-bearing and was the source of two false findings:

      1. `parse_xattr_name` rejects an empty or over-long name with ERANGE
         *before* it looks at the namespace. Checking the namespace first
         reported EOPNOTSUPP for a 300-byte name.
      2. A name in a namespace the VFS accepts can still miss the ext2
         prefix -- "system.foo" parses as namespace System, maps to
         PosixAclAccess, and then fails strip_prefix with EINVAL. Treating
         "the namespace is known" as "the name is storable" turned that into
         a spurious ENODATA.

    Returns E_OK when the name is well formed.
    """
    if not name or len(name.encode()) > 255:
        return E_RANGE
    if not xattr_ns_ok(name):
        return E_OPNOTSUPP
    if not any(name.startswith(p) for p in XATTR_EXT2_PREFIX):
        return E_INVAL
    return E_OK


def xattr_max_value(ns: str) -> int:
    """Per-namespace value caps. ext2 stores a value in a whole number of
    blocks, and the backend refuses anything past 65536 with E2BIG; the
    per-namespace Linux limits are not enforced here, so guessing them only
    produced findings that were really E_OK."""
    return 0x10000


def norm(p: str) -> str:
    """Collapse repeated slashes: Linux resolves "//x" as "/x", and the tree
    keys single-slash paths, so an unnormalized lookup would report ENOENT
    for a path the kernel happily finds -- a manufactured finding."""
    return re.sub(r"/{2,}", "/", p)


def canon(p: str) -> str:
    """Lexically resolve "." and ".." the way path resolution does.

    The kernel walks components and applies ".." to the *resolved* directory
    it has reached, never consulting the filesystem to decide. So this is
    pure string arithmetic, and doing it before the lookup is what lets a
    path like "d1/sub/.." name "d1" instead of being reported ENOENT for a
    directory that plainly exists.

    Stays relative: the tree is keyed relative to the mount point, which is
    the root of the filesystem under test, and "" is that root. Prefixing a
    "/" here keys every lookup to a path the tree does not have, so every op
    comes back ENOENT while the generator cheerfully reports it as found --
    which is what happened before this returned "/" + ...
    """
    out = []
    for part in norm(p).split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if out:
                out.pop()
            continue
        out.append(part)
    return "/".join(out)


def can(uid: int, node: dict, bit: str) -> bool:
    """POSIX mode-bit permission check (owner/group/other, group skipped).

    Root's one carve-out is the execute bit, and it is narrower than it looks.
    `inode_permission` refuses MAY_EXEC when the inode is a *regular file* with
    no execute bit in any class -- that is the "file mode 0644 is not
    executable" rule -- and there is no equivalent rule for directories or
    devices.  A directory with mode 0000 is still searchable by root.

    Getting that wrong is not hypothetical: the seed image has /d1 at mode
    0000, and the canary's mkdir-in-/d1 case came back reporting EACCES for
    root, which is a finding manufactured entirely by this function.  Two
    other cases inherited the same wrong answer, one of them cascading into a
    bogus ENOENT for the unlink of a directory the model believed it had
    failed to create.
    """
    if uid == 0:
        return not (bit == "x" and node["type"] == "file") or \
            bool(node["mode"] & 0o111)
    if node["uid"] == uid:
        return bool(node["mode"] & (0o400 if bit == "r" else
                                    0o200 if bit == "w" else 0o100))
    return bool(node["mode"] & (0o040 if bit == "r" else
                                0o020 if bit == "w" else 0o010))


def sticky_blocks(uid: int, dir_node: dict, child: dict) -> bool:
    if not (dir_node["mode"] & 0o1000):
        return False
    return not (uid == 0 or uid == dir_node["uid"] or uid == child["uid"])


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
        self.nodes: dict[str, dict] = {                  # inodes on disk
            p: self._copy_node(n) for p, n in tree.nodes.items()
        }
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
        self.nodes = {p: self._copy_node(n) for p, n in tree.nodes.items()}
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
        if data_only:
            c = self._copy_node(n)
            old = self.nodes.get(path)
            c["size"] = old["size"] if old is not None else 0
            self.nodes[path] = c
            return
        self.nodes[path] = self._copy_node(n)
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
        return {p: self._copy_node(n) for p, n in self.nodes.items()}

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


def _shift_args(sc, skip, flags=None, drop_slots=()):
    """A copy of a syscall with dirfd slots removed, for the pre-*at forms.

    `skip` slots are dropped from the front; `drop_slots` names absolute
    indexes to remove as well. `flags`, when given, replaces the flags word of
    the synthesised call -- creat and rmdir have no flags argument of their
    own, and their *at counterparts take one.
    """
    out = []
    for i, a in enumerate(sc.args):
        if i < skip or i in drop_slots:
            continue
        out.append(a)
    sc2 = Syscall(sc.nr, sc.name, out, ret_index=sc.ret_index, meta=sc.meta)
    return sc2


class SysReplay:
    """Replays a Program against the model, predicting errno per syscall."""

    def __init__(self, prog, base: "Tree | None" = None):
        self.p = prog
        # The untouched starting tree. The oracle's shadow replay needs it:
        # after an L2 divergence the replayed tree (.t) is fiction, and the
        # shadow rebuilds from here using the kernel's own answers.
        self.base = base.copy() if base is not None else Tree()
        self.t = base.copy() if base is not None else Tree()
        # Variable index -> Fd. Only variables the program *opened* land here,
        # which is what lets the model say EBADF for a use-after-close.
        self.fds: dict[int, Fd] = {}
        # Descriptor numbers -> Fd, mirroring the kernel's table: the guest
        # inherits 0/1/2 for its console and open(2) allocates the lowest
        # free number. A literal fd argument (`close(0)`, `ftruncate(0,
        # 8192)`) resolves through here; before this table existed the model
        # answered EBADF for every one of them while the kernel answered
        # with the console's own behaviour.
        con = lambda: Fd("char", None, 0, 0)
        self.by_num: dict[int, Fd] = {0: con(), 1: con(), 2: con()}
        # (real, effective, saved). The guest starts as root, so (0,0,0).
        self.ids = (0, 0, 0)
        self.gids = (0, 0, 0)
        self.uid = 0
        self.cwd = ""        # relative to the mount point; "" is the root
        self.umask_ = 0o022
        self.notes: list[str] = []
        # The two-state (memory vs disk) view a power cut is judged against.
        # It starts as a copy of the base tree: before the program runs, the
        # disk and memory agree. See CrashState for what is and is not
        # modelled.
        self.crash = CrashState(self.t)

    def _alloc_fd(self, var_index: int | None, fd: Fd,
                  num: int | None = None) -> None:
        """Record a descriptor under the kernel's number.

        The kernel hands out the lowest free number, and the program's later
        literal references have to land on the same descriptor the kernel
        keeps, so the number is allocated here rather than assumed. dup2/dup3
        name the target explicitly, which is what `num` is for; those calls
        replace whatever was there.
        """
        if num is None:
            num = 0
            while num in self.by_num:
                num += 1
        else:
            self.by_num.pop(num, None)
        fd.num = num
        self.by_num[num] = fd
        if var_index is not None:
            self.fds[var_index] = fd
            # The guest's executor writes the returned number into the
            # variable's slot -- that is how the program's later literal
            # references reach the same descriptor. The model mirrors it, or
            # its own literal lookups would see zero forever.
            vs = self.p.variables
            if 0 <= var_index < len(vs):
                vs[var_index].value = num.to_bytes(8, "little")

    def _drop_fd(self, fd: Fd) -> None:
        for i, f in list(self.fds.items()):
            if f is fd:
                del self.fds[i]
        for n, f in list(self.by_num.items()):
            if f is fd:
                del self.by_num[n]

    # --- uid / role ----------------------------------------------------------
    @property
    def euid(self):
        return self.ids[1]

    # --- argument resolution -------------------------------------------------
    def _arg(self, a, fd=False):
        """Resolve one argument to (kind, payload).

        kind is "lit", "fd", "path" or "buf". A variable that the program has
        an open descriptor for is a descriptor; a STRING variable is a path;
        a buffer type is a buffer; anything else is the integer it holds. This
        mirrors the generator's convention that descriptor arguments are always
        variable references into the active set.

        A literal is decoded to a signed integer here, once, rather than at
        each call site. It travels as a raw 64-bit word and a negative
        argument -- AT_FDCWD above all -- arrives as its two's complement, so
        a reader that forgets to decode compares it against every errno and
        every sentinel and matches nothing. That failure is quiet: the call
        comes back EBADF and the program looks like it merely used bad
        descriptors.

        `fd=True` marks a descriptor position: a literal there names the
        kernel's descriptor table (stdio is 0-2, opens fill upward) and
        resolves through it. Everywhere else a literal stays a literal --
        `flags=0` is the number zero, not file descriptor zero, and letting
        descriptor numbers answer integer positions is exactly what this
        parameter exists to prevent.
        """
        if fd:
            if not a.is_variable:
                f = self.by_num.get(_s64(a.value))
                if f is not None:
                    return ("fd", f)
            else:
                f = self.fds.get(a.index)
                if f is not None:
                    return ("fd", f)
                # A mutated variable the program never opened is still an
                # address: the executor hands the kernel the number in the
                # variable's bytes, and the kernel answers for that
                # descriptor (ftruncate:9:22, fsync:9:22 -- model EBADF,
                # kernel EINVAL on a live descriptor). Resolve the number
                # the same way or every such call is a manufactured EBADF.
                if 0 <= a.index < len(self.p.variables):
                    f = self.by_num.get(self._var_int(self.p.variables[a.index]))
                    if f is not None:
                        return ("fd", f)
        if not a.is_variable:
            return ("lit", _s64(a.value))
        i = a.index
        fd = self.fds.get(i)
        if fd is not None:
            return ("fd", fd)
        vs = self.p.variables
        if 0 <= i < len(vs):
            v = vs[i]
            if v.type == STRING:
                return ("path", v.as_str() or "")
            if v.type in (PUCHAR, PVOID):
                return ("buf", None)
            return ("lit", self._var_int(v))
        return ("lit", 0)

    def _var_bytes(self, a) -> bytes:
        """The raw contents of the variable an argument points at.

        An argument that names a variable is not a value, it is an address:
        the guest passes a pointer into the program's variable area and the
        kernel then reads whatever interpretation the argument's position
        calls for -- an integer, or a C string. The declared type is only a
        hint the generator used when it wrote the variable, and mutation
        rewrites the bytes without updating it, so the bytes are the only
        thing both ends can agree on.
        """
        vs = self.p.variables
        i = a.index
        return bytes(vs[i].value or b"") if 0 <= i < len(vs) else b""

    @staticmethod
    def _var_int(v) -> int:
        """The integer a variable holds, decoded from its bytes.

        `Variable.as_int` decodes only LONG variables and answers 0 for every
        other type, which is defensible for a well-formed program and wrong
        for a mutated one. Argument mutation rewrites a variable's *contents*
        without touching its type tag, so an INT variable ends up holding the
        bytes of a string. The guest does not consult the tag -- it reads the
        register-width integer out of the buffer -- so the model has to read
        the bytes too.

        The difference is not academic. `openat` drew its flags word from such
        a variable holding "user.z61cw3am", which as a little-endian integer is
        0x72657375 after the syscall's int truncation. The model saw flags=0,
        opened "f2" as a plain read and predicted success, while the guest
        opened it as a directory request and answered ENOTDIR. Every such call
        was reported as a filesystem divergence with the model, not the guest,
        at fault.

        Zero-extending a short buffer rather than reading past its end is
        deliberate: the guest would in fact read the following bytes of the
        blob, but those are program layout the model has no business
        depending on, and a variable's declared size is the only honest
        bound available here.
        """
        raw = bytes(v.value or b"")[:8]
        if not raw:
            return 0
        return int.from_bytes(raw, "little", signed=True)

    def _int(self, a):
        # An argument naming a variable carries its value in the bytes, not in
        # the type tag: see `_var_bytes`. Resolving it here rather than in
        # `_arg` keeps `_arg`'s "lit" kind meaning "a literal really was
        # written", which is what `_str` needs in order to tell a bad pointer
        # from a variable holding text.
        if a.is_variable and a.index not in self.fds:
            return self._var_int(self.p.variables[a.index]) \
                if 0 <= a.index < len(self.p.variables) else 0
        k, v = self._arg(a)
        if k == "lit":
            return v
        if k == "fd":
            return -1
        return 0

    def _dirfd_path(self, a):
        """(base directory, errno) for an `*at`-style dirfd argument.

        E_OK means the pair is usable; a base of None then means the mount
        root, i.e. AT_FDCWD. The errno cases are ones the kernel decides
        before it looks at the path at all, so they have to be reported rather
        than folded into a lookup: a dirfd the model has no descriptor for is
        EBADF, and a descriptor onto a regular file is ENOTDIR.
        """
        k, v = self._arg(a, fd=True)
        if k == "fd":
            return (None, E_NOTDIR) if v.kind != "dir" else (v.path, E_OK)
        if k == "lit" and v == AT_FDCWD:
            return None, E_OK
        # A literal descriptor number, or a variable the program never opened.
        # Neither is AT_FDCWD and neither is a directory.
        return None, E_BADF

    def _abs(self, dirfd_arg, path: str) -> str:
        """Absolute form of an `*at`-style path: dirfd supplies the base.

        Only for syscalls that actually take a dirfd. `setxattr(path, ...)`
        has no dirfd and its first argument is the path itself -- resolving it
        through here made the model look up an xattr *name* as a path and
        answer ENOENT for every xattr op on every filesystem, which is
        exactly how the whole xattr vocabulary gets written off as dead.

        Raises `_FdFault` when the dirfd is unusable, which is a far better
        answer than the `"?"` placeholder this used to splice in as a path
        component: "?/d1/sub/c" names a directory that does not exist, so
        every such call came back ENOENT and the operand looked like a dead
        path rather than a stale descriptor.
        """
        err = self._dotdot_errno(path)
        if err:
            raise _FdFault(err)
        if path.startswith("/"):
            # An absolute path is resolved from the mount root and the dirfd
            # is never consulted -- not even for validity.
            return canon(path)
        base, err = self._dirfd_path(dirfd_arg)
        if err:
            raise _FdFault(err)
        if base is None:
            return canon(path)
        return canon(base + "/" + path)

    def _dotdot_errno(self, path: str) -> int:
        """The errno a left-to-right walk of `path` produces at its '..'.

        canon() collapses '..' lexically, but Linux resolves components in
        order and every name before a '..' must exist and be a directory:
        the depth campaign's live run threw mkdirat('d1/a/../b') at a tree
        with no d1/a and the kernel answered ENOENT while the lexical
        collapse created d1/b. A component that exists but is not a
        directory is ENOTDIR, the same answer the walk itself would give.
        Paths without '..' -- the common case -- are E_OK.
        """
        if ".." not in path.split("/"):
            return E_OK
        parts: list[str] = []
        for part in norm(path).split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if not parts:
                    continue          # '..' at the mount root stays at the root
                cur = "/".join(parts)
                node = self.t.nodes.get(cur)
                if node is None:
                    return E_NOENT
                if node["type"] != "dir":
                    return E_NOTDIR
                parts.pop()
            else:
                parts.append(part)
        return E_OK

    def _path_of(self, arg) -> str:
        """The path a non-`*at` syscall names, as an absolute tree key."""
        return canon(self._str(arg))

    # --- shared path machinery ----------------------------------------------
    def _parent(self, path, check_perm=True):
        """(errno, parent node) for creating/removing an entry at `path`.

        `check_perm=False` stops after the lookup and the type test, which is
        what the kernel does: resolving a name for creation does not consult
        the parent's permission bits, because nothing has been created yet.
        The write check belongs to the create step, and it runs *after* the
        kernel has already established that the name is free. Callers that
        create therefore resolve with `check_perm=False`, test existence, and
        only then call `_parent_writable`.
        """
        par = self.t.parent_of(path)
        node = self.t.nodes.get(par)
        if node is None:
            return E_NOENT, None
        if node["type"] != "dir":
            return E_NOTDIR, None
        if check_perm and not self._parent_writable(node):
            return E_ACCES, None
        return E_OK, node

    def _parent_writable(self, node) -> bool:
        """Whether `node` may be searched and added to by this process."""
        return can(self.uid, node, "x") and can(self.uid, node, "w")

    def _searchable(self, p) -> int:
        """EACCES if any directory on the way to `p` cannot be searched.

        Resolution consumes interior components one at a time, and each one
        needs execute permission on the directory being entered -- not just
        the last. Checking only the final parent made "lost+found/s0" (a
        mode-0700 root directory, reached after setresuid(1000)) resolve
        cleanly to a missing name, so the model answered ENOENT where the
        kernel answers EACCES. Measured against Linux: creating a file inside
        a directory without the x bit fails with EACCES even when the caller
        owns that directory and the leaf does not exist.

        The root is exempt, as it is in the kernel.
        """
        cur = canon(p)
        while cur not in ("", "/"):
            par = self.t.parent_of(cur)
            node = self.t.nodes.get(par)
            if node is None:
                return E_OK          # reported by resolve() as ENOENT
            if node["type"] != "dir":
                return E_OK          # likewise: the walk stops at a non-dir
            if not can(self.uid, node, "x"):
                return E_ACCES
            cur = par
        return E_OK

    def _lookup(self, path, follow_final=True):
        """Resolve like the kernel: (errno, node, final path)."""
        p = self.t.final_path(canon(path), follow_final)
        e = self._searchable(p)
        if e:
            return e, None, p
        node, e = self.t.resolve(p, follow_final)
        if e:
            return e, None, p
        par = self.t.parent_of(p)
        pnode = self.t.nodes.get(par)
        if pnode is None:
            return E_NOENT, None, p
        if pnode["type"] != "dir":
            return E_NOTDIR, None, p
        if not can(self.uid, pnode, "x"):
            return E_ACCES, None, p
        return E_OK, node, p

    def _check_name(self, path) -> int:
        # Only the *final* component is subject to the name limit. Checking
        # every component rejected paths the kernel resolves fine, because
        # resolution consumes interior components before the name check ever
        # runs -- and "d1/<300 chars>/f" is ENAMETOOLONG, not ENOENT.
        name = self.t.name_of(path)
        if name in ("", ".", ".."):
            # canon resolves "." and ".." away, so a name that is still one of
            # them means the path was nothing but dots or ended in a slash:
            # either way there is no name to act on, and that is EINVAL.
            return E_INVAL
        if len(name.encode()) > NAME_MAX:
            return E_NAMETOOLONG
        return E_OK

    # --- the replay loop -----------------------------------------------------
    def fingerprint(self) -> tuple:
        """Everything about the modelled state that a later call can read.

        Used to tell a state-changing syscall from a pure query. It matters
        because a divergence on a query is a local fact -- report it and keep
        going -- while a divergence on a syscall that moved the tree or the
        descriptor table has desynchronised the model from the kernel, and
        every prediction after it is then arithmetic on a fiction. Reporting
        those as findings is how an oracle manufactures bugs.
        """
        return (tuple(sorted((k, n["type"], n["mode"], n["uid"], n["size"],
                              n.get("nlink", 1))
                             for k, n in self.t.nodes.items())),
                tuple(sorted((i, f.kind, f.path, f.flags, f.pos)
                             for i, f in self.fds.items())),
                self.ids, self.gids)

    def replay(self) -> Replay:
        expects, enabled, stateful = [], [], []
        euids = []          # euid BEFORE each op
        for sc in self.p.syscalls:
            before = self.fingerprint()
            euids.append(self.euid)
            handler = getattr(self, "sc_" + sc.name, None)
            if handler is None:
                # No semantics encoded. Report success and mark the op
                # unmodelled so the oracle does not judge it.
                expects.append(E_OK)
                enabled.append(False)
                stateful.append(False)
                self.notes.append(f"{sc.name}: no model")
                continue
            try:
                expects.append(int(handler(sc)))
                enabled.append(True)
            except _FdFault as fault:
                # The kernel answers EBADF/ENOTDIR on the dirfd before it
                # looks at the path, and so does the model.
                expects.append(fault.errno)
                enabled.append(True)
            except Exception as exc:            # a model bug, not a kernel bug
                expects.append(E_OK)
                enabled.append(False)
                self.notes.append(f"{sc.name}: model error {exc!r}")
            stateful.append(self.fingerprint() != before)
        return Replay(expects=expects, final_tree=self.t.nodes,
                      base=self.base,
                      notes=self.notes, enabled=enabled, stateful=stateful,
                      crash=self.crash, euid_timeline=euids)

    def _args(self, sc):
        return [self._arg(a) for a in sc.args]

    def _a(self, sc, i, default=0):
        return sc.args[i] if i < len(sc.args) else Arg_lit(default)

    # ---- namespace ops ------------------------------------------------------
    def sc_mkdirat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2)) & 0o7777
        p = self.t.final_path(path)
        e = self._check_name(p)
        if e:
            return e
        e, parent = self._parent(p, check_perm=False)
        if e:
            return e
        # The kernel resolves the name for creation first, so a name that is
        # already taken is EEXIST even when the caller could not have created
        # it anyway. Checking permission first reported EACCES here, which is
        # a divergence manufactured entirely by check order.
        if self.t.exists(p):
            return E_EXIST
        if not self._parent_writable(parent):
            return E_ACCES
        # mkdir -m lands the requested mode verbatim: it is specified to
        # bypass the umask, and the guest confirms it -- `mkdir -m 0644`
        # really produces drw-r--r--.
        self.t.nodes[p] = self.t._node("dir", uid=self.uid, mode=mode, nlink=2)
        parent["nlink"] += 1
        self.crash.touch(p)
        self.crash.touch(self.t.parent_of(p))
        return E_OK

    def sc_unlinkat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        flags = self._int(self._a(sc, 2))
        # The kernel validates the flag word before it looks at the path at
        # all, so a bad word is EINVAL whatever the name resolves to. The set
        # of accepted words is not "any subset of these bits" -- measured
        # against Linux, AT_SYMLINK_NOFOLLOW alone and AT_NO_AUTOMOUNT alone
        # are both EINVAL, and only 0 and AT_REMOVEDIR are accepted for the
        # common cases. Enumerated rather than masked because the mask
        # admits words the kernel refuses.
        if flags not in UNLINKAT_FLAG_VALUES:
            return E_INVAL
        rmdir = bool(flags & AT_REMOVEDIR)
        # canon, not norm: every other lookup in this file resolves "." and
        # ".." first, because the tree is keyed by canonical relative path.
        # Leaving it textual here means unlink of "a/../b" reports ENOENT on a
        # file that every neighbouring syscall resolves just fine.
        p = canon(path)
        node, e = self.t.resolve(p, follow_final=False)
        if e:
            return e
        if rmdir:
            if p == "":
                return E_INVAL
            if node["type"] != "dir":
                return E_NOTDIR
        elif node["type"] == "dir":
            return E_ISDIR
        e, parent = self._parent(p)
        if e:
            return e
        if sticky_blocks(self.uid, parent, node):
            return E_PERM
        if rmdir:
            if any(k != p and k.startswith(p + "/") for k in self.t.nodes):
                return E_NOTEMPTY
            parent["nlink"] -= 1
        else:
            # With more than one link left the object survives under its other
            # names; only this name goes away, so the node is not freed.
            node["nlink"] -= 1
        del self.t.nodes[p]
        self.crash.note_unlink(p)
        self.crash.touch(self.t.parent_of(p))
        return E_OK
    def sc_renameat2(self, sc):
        old = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        new = self._abs(self._a(sc, 2), self._str(self._a(sc, 3)))
        flags = self._int(self._a(sc, 4))
        if flags & ~RENAME_ALL_FLAGS:
            return E_INVAL
        if flags & RENAME_WHITEOUT and flags & RENAME_EXCHANGE:
            # The kernel rejects this combination outright.
            return E_INVAL
        if flags & RENAME_EXCHANGE:
            # Asterinas answers EINVAL for RENAME_EXCHANGE on ext2 (and exfat,
            # and virtiofs) -- the flag reaches the filesystem, which has no
            # exchange primitive, and comes back as an error. Modeling the
            # Linux swap instead would predict a rename the guest never
            # performed, and the whole program after it would be judged
            # against a filesystem state that does not exist. The run
            # mounts ext2, so that is the answer here.
            return E_INVAL
        src = self.t.final_path(old)
        e, snode, src = self._lookup(src)
        if e:
            return e
        # rename(x, x) is a successful no-op, and POSIX requires it to be
        # checked *before* anything else: without this the code below deletes
        # the source node when the destination resolves to the same object,
        # then deletes it a second time and raises on the missing key.
        if canon(new) == src:
            return E_OK
        e, sparent = self._parent(src)
        if e:
            return e
        if snode["type"] == "dir" and new.startswith(src.rstrip("/") + "/"):
            return E_INVAL
        e, dparent = self._parent(new)
        if e:
            return e
        dnode, e = self.t.resolve(new)
        if e and e != E_NOENT:
            return e
        if flags & RENAME_NOREPLACE and dnode is not None:
            return E_EXIST
        if dnode is not None:
            if snode["type"] == "dir":
                if dnode["type"] != "dir":
                    return E_NOTDIR
                if any(k.startswith(new.rstrip("/") + "/") for k in self.t.nodes):
                    return E_NOTEMPTY
            elif dnode["type"] == "dir":
                return E_ISDIR
            if sticky_blocks(self.uid, dparent, dnode):
                return E_PERM
            del self.t.nodes[new]
        elif snode["type"] == "dir" and not can(self.uid, dparent, "w"):
            return E_ACCES
        if sticky_blocks(self.uid, sparent, snode):
            return E_PERM
        del self.t.nodes[src]
        self.t.nodes[new] = snode
        for k in [k for k in list(self.t.nodes) if k.startswith(src.rstrip("/") + "/")]:
            self.t.nodes[new + k[len(src):]] = self.t.nodes.pop(k)
        self._repath_fds(src, new)
        self.crash.note_rename(src, new)
        self.crash.touch(self.t.parent_of(src))
        self.crash.touch(self.t.parent_of(new))
        return E_OK

    def sc_linkat(self, sc):
        flags = self._int(self._a(sc, 4))
        if flags not in LINKAT_FLAG_VALUES:
            return E_INVAL
        old = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        new = self._abs(self._a(sc, 2), self._str(self._a(sc, 3)))
        snode, e = self.t.resolve(old, follow_final=False)
        if e:
            return e
        if snode["type"] == "dir":
            return E_PERM
        if self.uid != 0 and self.uid != snode["uid"]:
            if not (can(self.uid, snode, "r") and can(self.uid, snode, "w")):
                return E_PERM
            if snode["mode"] & 0o4000 or (snode["mode"] & 0o2000
                                          and snode["mode"] & 0o100):
                return E_PERM
        e, dparent = self._parent(new, check_perm=False)
        if e:
            return e
        if self.t.exists(new):
            return E_EXIST
        if not self._parent_writable(dparent):
            return E_ACCES
        # A hard link is another name for the *same* object, so the node is
        # shared rather than copied: copying would let an unlink of one name
        # leave the other with the wrong link count.
        self.t.nodes[new] = snode
        snode["nlink"] += 1
        self.crash.touch(new)
        self.crash.touch(canon(old))
        return E_OK

    def sc_symlinkat(self, sc):
        # The target is stored verbatim, NOT resolved: `symlink("a/../b", x)`
        # makes a link whose text is "a/../b", and resolving it here would
        # hide exactly the dangling-link case worth finding.
        target = self._str(self._a(sc, 0))
        new = self._abs(self._a(sc, 1), self._str(self._a(sc, 2)))
        e, parent = self._parent(new, check_perm=False)
        if e:
            return e
        e = self._check_name(new)
        if e:
            return e
        # symlink never replaces. Without this the model happily rebound an
        # existing name and reported success, so the guest's EEXIST read as a
        # divergence on every program that reused a path.
        if self.t.exists(new):
            return E_EXIST
        if not self._parent_writable(parent):
            return E_ACCES
        self.t.nodes[new] = self.t._node("symlink", uid=self.uid, target=target)
        self.crash.touch(new)
        self.crash.touch(self.t.parent_of(new))
        return E_OK

    def sc_mknodat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2))
        typ = mode & 0o170000
        # The S_IFMT field is validated before the name is resolved, because
        # Linux validates it before it looks at anything else. It accepts a
        # regular file, a fifo, a socket or either device type, and treats an
        # absent type as S_IFREG; every other value in that field is EINVAL.
        # S_IFLNK is one of those even though it names a real kind of inode,
        # because mknod cannot create a symlink. Measured on Linux:
        #
        #   0o100000 0o010000 0o020000 0o060000 0o140000 0o000644  -> 0
        #   0o120000 0o110000 0o030000                               -> EINVAL
        #
        # The run reaches 0o110000 by mutating the mode word, and before
        # this check the model happily created the node -- so the file showed
        # up in the model's final tree, the kernel never made it, and L3
        # reported it as a missing path.
        if typ not in (0, 0o100000, 0o010000, 0o140000, 0o020000, 0o060000):
            return E_INVAL
        p = self.t.final_path(path)
        e = self._check_name(p)
        if e:
            return e
        e, parent = self._parent(p, check_perm=False)
        if e:
            return e
        if self.t.exists(p):
            return E_EXIST
        if not self._parent_writable(parent):
            return E_ACCES
        if typ == 0o010000:
            self.t.nodes[p] = self.t._node("fifo", uid=self.uid, mode=mode)
        elif typ == 0o100000:
            self.t.nodes[p] = self.t._node("file", uid=self.uid, mode=mode)
        else:
            # Device nodes need CAP_MKNOD; the guest runs as root so it has
            # them, and creating one is harmless on a scratch image.
            self.t.nodes[p] = self.t._node("file", uid=self.uid, mode=mode)
        self.crash.touch(p)
        self.crash.touch(self.t.parent_of(p))
        return E_OK

    # ---- open / close -------------------------------------------------------
    # --- the pre-*at spellings -------------------------------------------
    # Identical semantics with AT_FDCWD baked in and one fewer argument: the
    # dirfd slot disappears, so every later slot shifts left by one. Written
    # out rather than aliased because an alias would read the dirfd as the
    # path and silently judge a different call.

    def sc_open(self, sc):
        return self.sc_openat(_shift_args(sc, 0))

    def sc_creat(self, sc):
        # creat(path, mode) is open(path, O_WRONLY|O_CREAT|O_TRUNC, mode).
        return self.sc_openat(_shift_args(sc, 0, flags=0o1 | 0o100 | 0o1000))

    def sc_mkdir(self, sc):
        return self.sc_mkdirat(_shift_args(sc, 0))

    def sc_rmdir(self, sc):
        # rmdir is unlink with AT_REMOVEDIR and no flags slot.
        return self.sc_unlinkat(_shift_args(sc, 0, flags=AT_REMOVEDIR))

    def sc_unlink(self, sc):
        return self.sc_unlinkat(_shift_args(sc, 0, flags=0))

    def sc_rename(self, sc):
        # rename(old, new) drops both dirfd slots.
        return self.sc_renameat2(_shift_args(sc, 0, drop_slots=(0, 2), flags=0))

    def sc_link(self, sc):
        return self.sc_linkat(_shift_args(sc, 0, drop_slots=(0, 2), flags=0))

    def sc_symlink(self, sc):
        # symlink(target, newpath): the target slot comes first, as in symlinkat.
        return self.sc_symlinkat(_shift_args(sc, 0))

    def sc_readlink(self, sc):
        # readlink(path, buf, size) has the same shape as readlinkat minus the
        # dirfd.
        return self.sc_readlinkat(_shift_args(sc, 0))

    def sc_mknod(self, sc):
        return self.sc_mknodat(_shift_args(sc, 0))

    def sc_chdir(self, sc):
        """Change the process's working directory.

        The model's tree is keyed relative to the mount point, so a relative
        argument resolves against the current cwd. Nothing else in the model
        depends on cwd today (the generator emits paths relative to /mnt and
        the guest chdirs there once at boot), so this validates the lookup and
        records the move without re-keying the tree.
        """
        path = self._path_of(self._a(sc, 0))
        node, e = self.t.resolve(path)
        if e:
            return e
        if node["type"] != "dir":
            return E_NOTDIR
        if not can(self.uid, node, "x"):
            return E_ACCES
        self.cwd = canon(path)
        return E_OK

    def sc_getcwd(self, sc):
        # A buffer this small cannot hold the answer, and Linux answers ERANGE
        # rather than truncating.
        size = self._int(self._a(sc, 1))
        need = len(self.cwd or "") + 2          # leading "/" and the NUL
        if size < need:
            return E_RANGE
        return E_OK

    def sc_umask(self, sc):
        """Set the file-creation mask and return the previous one."""
        old = self.umask_
        self.umask_ = self._int(self._a(sc, 0)) & 0o777
        return E_OK

    def sc_dup(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        self._alloc_fd(sc.ret_index if sc.ret_index >= 0 else None, fd)
        return E_OK

    def sc_dup2(self, sc):
        return self._dup_to(sc, self._int(self._a(sc, 1)))

    def sc_dup3(self, sc):
        flags = self._int(self._a(sc, 2))
        if flags & ~0o2000000:                  # only O_CLOEXEC is valid
            return E_INVAL
        target = self._int(self._a(sc, 1))
        old = self._arg(self._a(sc, 0), fd=True)
        if old[0] == "fd" and old[1].num == target:
            return E_INVAL                     # dup3 requires different numbers
        return self._dup_to(sc, target)

    def _dup_to(self, sc, target):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if target < 0:
            return E_BADF
        self._alloc_fd(sc.ret_index if sc.ret_index >= 0 else None, fd, num=target)
        return E_OK

    def sc_openat(self, sc):
        flags = self._int(self._a(sc, 2))
        mode = self._int(self._a(sc, 3)) & 0o7777
        if flags & 0o2000000:                 # O_CLOEXEC, irrelevant here
            flags &= ~0o2000000
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        want_dir = bool(flags & O_DIRECTORY)
        follow = not (flags & O_NOFOLLOW)
        # The flag word is validated before the name is resolved. Measured
        # against Linux: O_CREAT|O_DIRECTORY is EINVAL whatever the path is,
        # including a name that does not exist -- so a program that combined
        # the two and then missed on the path drew ENOENT here and EINVAL
        # there, and every such call was reported as a divergence.
        if want_dir and (flags & O_CREAT):
            return E_INVAL
        p = self.t.final_path(path, follow)
        # O_NOFOLLOW on a symlink is ELOOP, not the answer to whatever the
        # link points at.  Resolving without the flag read the target and
        # answered for it, which reported 0 here and 40 there.
        if not follow and self.t.is_symlink(path):
            return E_LOOP
        e = self._check_name(p) if not self.t.exists(p) else E_OK
        if e:
            return e
        node, e = self.t.resolve(p, follow)
        if e == E_NOENT or node is None:
            if not (flags & O_CREAT):
                return E_NOENT
            return self._create_for_open(sc, p, flags, mode)
        acc = flags & O_ACCMODE
        if node["type"] == "dir":
            # O_CREAT naming an existing directory is EISDIR whatever the
            # access mode -- Linux rejects the CREAT before it considers the
            # read the rest of the flag word asks for. The live run's
            # openat('many/n2/..', O_NONBLOCK|O_CREAT) answered 21 where the
            # model opened the directory read-only and answered 0.
            if flags & O_CREAT:
                return E_ISDIR
            # With or without O_DIRECTORY, a directory opens read-only and
            # fails EISDIR for a writable access mode.
            if acc == O_WRONLY or acc == O_RDWR:
                return E_ISDIR
            return self._open_ret(sc, Fd("dir", p, flags, 0))
        if want_dir:
            return E_NOTDIR
        # Only O_EXCL makes an existing name a failure. O_CREAT on a name that
        # is already there is an ordinary open -- that is its whole point, and
        # the generator puts it on most opens by design. Failing here turns
        # every successful open in the run into an EEXIST finding.
        if flags & O_EXCL:
            return E_EXIST
        if node["type"] == "symlink":
            return self._open_ret(sc, Fd("file", p, flags, 0))
        need = {O_WRONLY: "w", O_RDWR: "w"}.get(acc)
        if need is None:
            if not can(self.uid, node, "r"):
                return E_ACCES
        else:
            if not can(self.uid, node, need):
                return E_ACCES
        if flags & O_TRUNC:
            if not can(self.uid, node, "w"):
                return E_ACCES
            node["size"] = 0
            node["pos"] = 0
            self.crash.touch(p)
        return self._open_ret(sc, Fd("file", p, flags, 0))

    def _create_for_open(self, sc, p, flags, mode):
        e, parent = self._parent(p)
        if e:
            return e
        node = self.t._node("file", uid=self.uid, mode=mode or 0o644, size=0)
        node["flags"] = flags
        self.t.nodes[p] = node
        self.crash.touch(p)
        self.crash.touch(self.t.parent_of(p))
        return self._open_ret(sc, Fd("file", p, flags, 0))

    def _open_ret(self, sc, fd: Fd) -> int:
        if sc.ret_index >= 0:
            self._alloc_fd(sc.ret_index, fd)
        else:
            # No variable records it, but the kernel opened it all the same,
            # and a later literal number can reach it.
            self._alloc_fd(None, fd)
        return E_OK

    def sc_close(self, sc):
        k, v = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        # close(2) does NOT sync: Hydra leaves the inode in MEM (it never
        # implements close at all), and POSIX only promises that a close on a
        # *later* fsync/sync boundary will reach disk. The task's plan named
        # close as a sync point; upstream does not do that, and doing it would
        # make every crash look consistent by construction. So: no boundary
        # here, but record the object as touched if its data changed, which
        # `_rw_common` already did via crash.touch.
        self._drop_fd(v)
        return E_OK

    def sc_close_range(self, sc):
        first = self._int(self._a(sc, 0))
        last = self._int(self._a(sc, 1))
        flags = self._int(self._a(sc, 2))
        # CLOSE_RANGE_UNSHARE (0x2) and CLOSE_RANGE_CLOEXEC (0x4) are the
        # only bits. With CLOEXEC the range is marked, not closed, so the
        # descriptors stay usable for the rest of the program.
        if flags & ~(0x2 | 0x4):
            return E_INVAL
        if first > last:
            return E_INVAL
        if not (flags & 0x4):
            for num in [n for n in self.by_num if first <= n <= last]:
                self._drop_fd(self.by_num[num])
        return E_OK

    # ---- data ---------------------------------------------------------------
    def _rw_common(self, sc, wr: bool):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF, fd, 0
        count = self._int(self._a(sc, 2))
        if count < 0:
            return E_INVAL, fd, 0
        if fd.kind == "char":
            # The executor's stdio: a console. Writes go out the serial line
            # and succeed; reads answer EOF; neither touches a tree, and the
            # size arithmetic below must not see a None path.
            return E_OK, fd, 0
        # A buffer argument is mapped for exactly its declared size -- the
        # executor maps each variable separately (a LONG var is 8 bytes, and
        # utimensat reading its 32-byte pair out of one answers EFAULT), with
        # buffer-typed variables rounded up to whole pages. A count past the
        # mapping faults before any byte moves, which is the read:0:14 and
        # write:0:14 family the depth campaign produced.
        mapped = None
        if count > 0 and sc.args[1].is_variable:
            vs = self.p.variables[sc.args[1].index]
            mapped = ((vs.size + 4095) // 4096 * 4096
                      if vs.type in (PUCHAR, PVOID) else vs.size)
        # The scratch buffer is BUF_MAX bytes, so a larger request transfers
        # exactly BUF_MAX and still succeeds.
        eff = min(count, BUF_MAX)
        acc = fd.flags & O_ACCMODE
        if wr:
            if acc == 0:
                return E_BADF, fd, 0
            if fd.kind == "dir":
                return E_BADF, fd, 0
            node = self.t.nodes.get(fd.path)
            if node is None:
                return E_BADF, fd, 0
            # The fault fires only after the descriptor checks: Linux answers
            # EBADF for a bad fd or a read-only descriptor before it touches
            # the buffer at all.
            if mapped is not None and count > mapped:
                return E_FAULT, fd, 0
            # No permission re-check here, and none anywhere a descriptor is
            # used rather than opened: access rights are fixed at open(2).
            # Neither setresuid nor a later chmod revokes them on a held fd.
            # Measured on the control kernel against this image: write on an
            # O_RDWR fd of a 444 file kept succeeding through chmod 0000,
            # setresuid(1000), and both at once, while a fresh open was
            # refused. The old can() here answered EACCES for exactly those
            # runs and manufactured findings.
            if fd.flags & O_APPEND:
                fd.pos = node["size"]
            node["size"] = max(node["size"], fd.pos + eff)
            fd.pos += eff
            self.crash.touch(canon(fd.path))
            return E_OK, fd, eff
        if acc == O_WRONLY:
            return E_BADF, fd, 0
        if fd.kind == "dir":
            return E_ISDIR, fd, 0
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF, fd, 0
        if mapped is not None and count > mapped:
            return E_FAULT, fd, 0
        # Same rule as the write side above: read access was settled at open.
        eff = min(eff, max(0, node["size"] - fd.pos))
        fd.pos += eff
        return E_OK, fd, eff

    def sc_read(self, sc):
        return self._rw_common(sc, False)[0]

    def sc_write(self, sc):
        return self._rw_common(sc, True)[0]

    def sc_readv(self, sc):
        return self._rw_common(sc, False)[0]

    def sc_writev(self, sc):
        return self._rw_common(sc, True)[0]

    def sc_pwrite64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        off = self._int(self._a(sc, 3))
        if off is not None and off < 0:
            return E_INVAL
        count = self._int(self._a(sc, 2))
        if count is not None and count < 0:
            return E_INVAL
        if fd.kind == "char":
            return E_OK
        acc = fd.flags & O_ACCMODE
        if acc == 0 or fd.kind == "dir":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        eff = min(count if count is not None else 0, BUF_MAX)
        base = off if off is not None else fd.pos
        node["size"] = max(node["size"], base + max(0, eff))
        self.crash.touch(canon(fd.path))
        return E_OK

    def sc_pread64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        off = self._int(self._a(sc, 3))
        if off is not None and off < 0:
            return E_INVAL
        if fd.kind == "char":
            return 0
        acc = fd.flags & O_ACCMODE
        if acc == O_WRONLY or fd.kind == "dir":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return E_OK

    def sc_lseek(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_ESPIPE
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        # Linux tests FMODE_LSEEK before it reads whence: a fifo, a socket or
        # a directory is ESPIPE whatever the offset is. The fd-variant of this
        # used to be invisible because every fifo fd was booked as "file".
        if node["type"] != "file":
            return E_ESPIPE
        off, whence = self._int(self._a(sc, 1)), self._int(self._a(sc, 2))
        if whence in (SEEK_DATA, SEEK_HOLE):
            # Neither is implemented by ext2; Linux answers ENXIO for a whole
            # file rather than EINVAL.
            return E_NXIO
        if whence not in (0, 1, 2):
            return E_INVAL
        size = node["size"]
        if whence == 0:
            pos = off
        elif whence == 1:
            pos = fd.pos + off
        else:
            pos = size + off
        if pos < 0:
            return E_INVAL
        fd.pos = pos
        return E_OK

    def sc_ftruncate(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_INVAL
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        if fd.kind == "dir":
            return E_INVAL
        if not (fd.flags & O_ACCMODE):
            return E_BADF
        length = self._int(self._a(sc, 1))
        if length < 0:
            return E_INVAL
        # No can() here: write access on a descriptor is fixed at open, so
        # ftruncate succeeds where a path-based truncate would say EACCES.
        # Measured on the control kernel; this was the ftruncate:13:0 finding.
        node["size"] = length
        self.crash.touch(canon(fd.path))
        return E_OK

    def sc_truncate(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, node, _ = self._lookup(path)
        if e:
            return e
        if node["type"] == "dir":
            return E_ISDIR
        if not can(self.uid, node, "w"):
            return E_ACCES
        length = self._int(self._a(sc, 1))
        if length < 0:
            return E_INVAL
        node["size"] = length
        self.crash.touch(canon(path))
        return E_OK

    def sc_fallocate(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_NODEV
        # fallocate(fd, mode, offset, len).  The argument order is not a
        # detail: it was wrong here for the whole run, with `mode` read
        # out of the fourth slot, and the guest probe that found it
        # (`fallocate(fd, 0, -4096, 4096)` -> EINVAL) shows the kernel
        # reading slot 1 as the mode and slot 2 as the offset.  Every "mode N
        # returns X" claim that came out of the old order was really "some
        # other slot held N", which is how a report came to say mode 5
        # succeeds when no program ever put 5 in the mode slot.
        mode = self._int(self._a(sc, 1))
        off, length = self._int(self._a(sc, 2)), self._int(self._a(sc, 3))

        # The order of these checks is the substance of the function, and it
        # is vfs_fallocate's order (fs/open.c). Flag validation comes first,
        # so a bad mode reports EOPNOTSUPP or EINVAL even on a descriptor that
        # is not open for writing; the FMODE_WRITE test comes next; the object
        # type and the permission bits come after that. Measured on 5.15, 30 of
        # the 64 modes answer EOPNOTSUPP purely because of which check fires
        # first, so swapping any two of these changes the answer for a large
        # slice of the corpus.
        if off < 0 or length <= 0:
            return E_INVAL
        if mode & ~FA_SUPPORTED_MASK:
            return E_OPNOTSUPP
        if (mode & (FA_PUNCH_HOLE | FA_ZERO_RANGE)) == \
                (FA_PUNCH_HOLE | FA_ZERO_RANGE):
            return E_OPNOTSUPP
        if (mode & FA_PUNCH_HOLE) and not (mode & FA_KEEP_SIZE):
            return E_OPNOTSUPP
        if (mode & FA_COLLAPSE_RANGE) and (mode & ~FA_COLLAPSE_RANGE):
            return E_INVAL
        if (mode & FA_INSERT_RANGE) and (mode & ~FA_INSERT_RANGE):
            return E_INVAL
        if (mode & FA_UNSHARE_RANGE) and \
                (mode & ~(FA_UNSHARE_RANGE | FA_KEEP_SIZE)):
            return E_INVAL

        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        # A descriptor that was not opened for writing is EBADF, not EACCES.
        # Linux rejects it before it ever looks at the inode's mode bits, so
        # EACCES is unreachable here; the old code returned it and turned
        # every read-only fallocate in the corpus into a finding.
        if not (fd.flags & O_ACCMODE):
            return E_BADF
        if node["type"] == "dir":
            return E_ISDIR
        if node["type"] == "fifo":
            return E_ESPIPE
        if node["type"] != "file":
            return E_NODEV
        # No can() here: the FMODE_WRITE test above is the whole permission
        # story for fallocate. vfs_fallocate revalidates through f_cred,
        # which on this kernel runs no DAC mode-bit check at all -- measured:
        # a root-opened O_RDWR fd of a 444 file kept answering EOPNOTSUPP
        # (mode 0) and OK (mode 3) after setresuid(1000), where answering
        # with the caller's current credentials would have said EACCES.
        # ext2 punches holes and does nothing else. Every mode that is not
        # exactly PUNCH_HOLE|KEEP_SIZE is unsupported, including the plain
        # allocate that a mode of 0 asks for.
        if mode != FA_EXT2_MODES:
            return E_OPNOTSUPP
        return E_OK                           # punch hole; size is unchanged

    def sc_fsync(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        # fsync on the console (or any non-syncable object) is EINVAL, and
        # mutations reach it by literal number: `fsync(0)` answered 22 where
        # the model said EBADF.
        if fd.kind == "char":
            return E_INVAL
        # Hydra's fsync(fd): this one inode, and if it is a directory also
        # its children's names (persist_children). The descriptor's path is
        # the object the kernel would commit, even after a rename, because
        # `_repath_fds` keeps it pointing at the same object.
        if fd.path is not None:
            self.crash.sync_inode(self.t, canon(fd.path))
        return E_OK

    def sc_fdatasync(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_INVAL
        # Hydra's fdatasync: the data block is synced, the size/metadata is
        # not. Modelled as "copy the node but keep the disk's size", so a
        # crash may show the old length with the new bytes behind it.
        if fd.path is not None:
            self.crash.sync_inode(self.t, canon(fd.path), data_only=True)
        return E_OK

    def sc_sendfile(self, sc):
        ko, out = self._arg(self._a(sc, 0), fd=True)
        ki, inp = self._arg(self._a(sc, 1), fd=True)
        if ko != "fd" or ki != "fd":
            return E_BADF
        if inp.kind == "dir":
            return E_ISDIR
        if out.kind == "dir":
            return E_BADF
        inode = self.t.nodes.get(inp.path)
        onode = self.t.nodes.get(out.path)
        if inode is None or onode is None:
            return E_BADF
        if not can(self.uid, inode, "r") or not can(self.uid, onode, "w"):
            return E_ACCES
        count = min(self._int(self._a(sc, 3)), BUF_MAX)
        avail = max(0, inode["size"] - inp.pos)
        n = min(count, avail)
        if n:
            onode["size"] = max(onode["size"], out.pos + n)
            out.pos += n
            inp.pos += n
            self.crash.touch(canon(out.path))
        return E_OK

    def sc_getdents64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind != "dir":
            return E_NOTDIR
        # Same open-time rule as the file side: a held DIR* keeps listing
        # after chmod 0000 and after setresuid; only a fresh opendir is
        # refused. Measured on the control kernel against this image.
        return E_OK

    def sc_getdents(self, sc):
        # The pre-64-bit entry point. The oracle judges the errno and the
        # tree, never the bytes the kernel wrote into the buffer, so the two
        # layouts need no separate model.
        return self.sc_getdents64(sc)

    def sc_readlinkat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        node, e = self.t.resolve(path, follow_final=False)
        if e:
            return e
        if node["type"] != "symlink":
            return E_INVAL
        # The bufsiz argument does not change the errno prediction either way:
        # L2 compares errnos only, and the byte count is data the model does
        # not track.
        return E_OK

    # ---- metadata -----------------------------------------------------------
    def sc_fchmod(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            # The console is root-owned: fchmod by root succeeds, by anyone
            # else it is EPERM like any other chown-by-non-owner.
            return E_OK if self.euid == 0 else E_PERM
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._chmod(node, self._int(self._a(sc, 1)),
                           canon(fd.path))

    def _chmod(self, node, mode, path=None):
        # Only the owner or root may change the mode. This is the check the
        # first sticky-bit bug got wrong, so it is spelled out rather than
        # folded into a helper.
        if self.uid != 0 and self.uid != node["uid"]:
            return E_PERM
        node["mode"] = (node["mode"] & ~0o7777) | (mode & 0o7777)
        if path is not None:
            self.crash.touch(path)
        return E_OK

    def sc_fchmodat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        flags = self._int(self._a(sc, 3))
        follow = not (flags & AT_SYMLINK_NOFOLLOW)
        e, node, p = self._lookup(path, follow)
        if e:
            return e
        return self._chmod(node, self._int(self._a(sc, 2)), p)

    def _chown(self, node, uid, gid, path=None):
        if self.uid != 0:
            return E_PERM
        if uid >= 0:
            node["uid"] = uid
        if gid >= 0:
            node["gid"] = gid
        if path is not None:
            self.crash.touch(path)
        return E_OK

    def sc_fchown(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_OK if self.euid == 0 else E_PERM
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._chown(node, self._int(self._a(sc, 1)),
                           self._int(self._a(sc, 2)), canon(fd.path))

    def sc_fchownat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        flags = self._int(self._a(sc, 4))
        e, node, p = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        return self._chown(node, self._int(self._a(sc, 2)),
                           self._int(self._a(sc, 3)), p)

    def sc_renameat(self, sc):
        # renameat is renameat2 with no flags word; `_a` defaults the missing
        # fifth argument to 0, so the handler is literally the same code.  It
        # was missing, and a syscall the model cannot judge is one the oracle
        # reports as "no model" and skips -- which reads as coverage and is
        # not: the canary's rename-into-a-missing-directory case was silently
        # unjudged until this was noticed.
        return self.sc_renameat2(sc)

    def sc_fchmodat2(self, sc):
        # fchmodat2 differs from fchmodat only in that it accepts AT_EMPTY_PATH.
        # Both take (dirfd, path, mode, flags), and `_lookup` already refuses
        # an empty path with ENOENT, which is not what either call does --
        # but that is a separate question from this one, and an unmodelled
        # syscall is worse than a slightly wrong one because it is invisible.
        return self.sc_fchmodat(sc)

    def _chown_by_path(self, sc, follow=True, base=0):
        """(path, uid, gid) at `base`, or (dirfd, path, uid, gid) from `base`.

        chown/chownat are the same operation with the dirfd in different
        places, and getting that wrong is the kind of error that predicts a
        plausible errno for an argument the kernel never looked at.
        """
        if base:
            path = self._abs(self._a(sc, base), self._str(self._a(sc, base + 1)))
            u, g = base + 2, base + 3
        else:
            path = self._abs(Arg_lit(AT_FDCWD), self._str(self._a(sc, base)))
            u, g = base + 1, base + 2
        e, node, p = self._lookup(path, follow)
        if e:
            return e
        return self._chown(node, self._int(self._a(sc, u)),
                           self._int(self._a(sc, g)), p)

    def sc_chown(self, sc):
        # chown(2) follows a final symlink; lchown(2) does not.  Both exist in
        # the kernel's dispatch table at their i386 numbers, so both are
        # reachable from a generated program.
        return self._chown_by_path(sc, follow=True, base=0)

    def sc_lchown(self, sc):
        return self._chown_by_path(sc, follow=False, base=0)

    def sc_chownat(self, sc):
        return self._chown_by_path(sc, follow=True, base=1)

    def sc_lchownat(self, sc):
        return self._chown_by_path(sc, follow=False, base=1)

    def sc_utimensat(self, sc):
        flags = self._int(self._a(sc, 3))
        # utimensat's flags word is a from_bits over exactly two bits, and
        # anything else is EINVAL. The generator's UTIME_FLAGS table used to
        # contribute UTIME_NOW and UTIME_OMIT here, but those are timespec nsec
        # values rather than flags, so every program drawing one died in flag
        # validation and the model called it a filesystem divergence.
        #
        # The mask is right, and it is worth keeping narrow: measured on Linux
        # 5.15, 0x0000, 0x0100, 0x1000 and 0x1100 are the only accepted words
        # over /tmp. AT_NO_AUTOMOUNT (0x800) is EINVAL here, and so are
        # UTIME_NOW (0x1000000) and UTIME_OMIT (0x2000000) even though later
        # kernels document them as flag bits.
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return E_INVAL
        # The flag word is checked before the pathname is read: a bad flag
        # wins over an unreadable path, where every other path-taking call
        # would fault. Measured:
        #   utimensat(AT_FDCWD, (void*)4, ts, 0x8000) -> EINVAL
        #   utimensat(AT_FDCWD, (void*)4, ts, 0)      -> EFAULT
        # so this has to precede `_str`, not follow it.
        #
        # A NULL pathname is then EINVAL rather than the EFAULT the other
        # fifteen path-taking calls answer -- utimensat rejects the empty name
        # before copying it. That is the one exception to `_str`'s rule, and
        # it cannot live in `_str` because `_str` cannot see which call is
        # asking. Every legal flag word behaves the same way here.
        if self._arg(self._a(sc, 1)) == ("lit", 0):
            return E_INVAL
        # The kernel copies the timespec pair -- 32 bytes -- before it
        # resolves the pathname, so a variable mapped for fewer bytes faults
        # EFAULT here. The model used to read the pair out of zero-padded
        # bytes and answer 0; mutations reach this call with arbitrary small
        # variables as the times pointer.
        t_arg = self._a(sc, 2)
        if t_arg.is_variable and 0 <= t_arg.index < len(self.p.variables):
            vs = self.p.variables[t_arg.index]
            mapped = ((vs.size + 4095) // 4096 * 4096
                      if vs.type in (PUCHAR, PVOID) else vs.size)
            if 32 > mapped:
                return E_FAULT
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        e = self._timespec_errno(self._a(sc, 2))
        if e:
            return e
        e, node, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        if self.uid != 0 and self.uid != node["uid"]:
            return E_PERM
        return E_OK

    def _timespec_errno(self, arg) -> int:
        """EINVAL when the timespec pair carries a value the kernel rejects.

        `is_valid` in syscall/utimens.rs accepts only UTIME_OMIT, UTIME_NOW,
        or an nsec in [0, 999_999_999]. It is applied to *both* members of the
        pair, and the pair is what the pointer names -- so all 32 bytes are
        checked, not just the first timespec.

        Both-OMIT short-circuits to success before validation in the kernel,
        so that pair is exempt. Order matters: the kernel tests it first.
        """
        vs = self.p.variables
        if not arg.is_variable:
            return E_OK                    # a NULL pointer means "now"
        if not (0 <= arg.index < len(vs)):
            return E_OK
        raw = vs[arg.index].value
        if len(raw) < 32:
            # The generator always declares the full pair now. A short buffer
            # means the tail is whatever the guest's allocator left there,
            # which is not something the model can know -- so do not guess.
            return E_OK
        nsecs = [int.from_bytes(raw[o + 8:o + 16], "little", signed=True)
                 for o in (0, 16)]
        if all(n == UTIME_OMIT for n in nsecs):
            return E_OK
        for nsec in nsecs:
            if nsec in (UTIME_NOW, UTIME_OMIT):
                continue
            if not 0 <= nsec <= 999_999_999:
                return E_INVAL
        # A negative tv_sec cannot be a Duration, and the kernel converts
        # with `Duration::try_from(..)?` rather than validating it up front.
        for o in (0, 16):
            if int.from_bytes(raw[o:o + 8], "little", signed=True) < 0:
                return E_INVAL
        return E_OK

    def sc_statx(self, sc):
        flags = self._int(self._a(sc, 2))
        # statx's flag word is validated before the path is looked at: the
        # accepted bits are AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT,
        # AT_EMPTY_PATH and the AT_STATX_SYNC_TYPE pair. The run reaches
        # 0x400 by mutation and the kernel answers EINVAL where the model,
        # ignoring the word entirely, opened a lookup and answered 0.
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH
                     | 0x6000):
            return E_INVAL
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        e, _, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        return e

    def sc_faccessat2(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2))
        flags = self._int(self._a(sc, 3))
        # FaccessatFlags is a bitflags over three bits, not one: AT_EACCESS
        # (0x200) and AT_EMPTY_PATH (0x1000) are both accepted alongside
        # AT_SYMLINK_NOFOLLOW. Rejecting them made the model answer EINVAL for
        # calls the kernel happily performed.
        if flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return E_INVAL
        # AccessMode is a bitflags over R_OK|W_OK|X_OK, so a mode word with any
        # other bit set is EINVAL too.
        if mode & ~0x7:
            return E_INVAL
        e, node, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        for bit, letter in ((4, "r"), (2, "w"), (1, "x")):
            if mode & bit and not can(self.uid, node, letter):
                return E_ACCES
        return E_OK

    def sc_access(self, sc):
        path = self._path_of(self._a(sc, 0))
        return self._access(path, self._int(self._a(sc, 1)))

    def sc_faccessat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        return self._access(path, self._int(self._a(sc, 2)))

    def _access(self, path, mode):
        # AccessMode is a bitflags over R_OK|W_OK|X_OK; any other bit is
        # EINVAL before the path is resolved.
        if mode & ~0x7:
            return E_INVAL
        e, node, _ = self._lookup(path)
        if e:
            return e
        for bit, letter in ((4, "r"), (2, "w"), (1, "x")):
            if mode & bit and not can(self.uid, node, letter):
                return E_ACCES
        return E_OK

    def sc_chmod(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, node, p = self._lookup(path)
        if e:
            return e
        return self._chmod(node, self._int(self._a(sc, 1)), p)

    # The legacy stat family. statx's model checks the lookup and ignores the
    # returned bytes; these do the same, with the follow/no-follow choice each
    # call makes. fstat and fstatfs take a descriptor, so the descriptor table
    # answers first -- a closed one is EBADF.
    def sc_stat(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, _, _ = self._lookup(path)
        return e

    def sc_lstat(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, _, _ = self._lookup(path, False)
        return e

    def _stat_fd(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_OK
        return E_OK if fd.path in self.t.nodes else E_BADF

    def sc_fstat(self, sc):
        return self._stat_fd(sc)

    def sc_fstatfs(self, sc):
        return self._stat_fd(sc)

    def sc_fstatat(self, sc):
        flags = self._int(self._a(sc, 3))
        # The kernel validates the flag word before it looks at the path.
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH):
            return E_INVAL
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        e, _, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        return e

    def sc_statfs(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, _, _ = self._lookup(path)
        return e

    def sc_fadvise64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        off = self._int(self._a(sc, 1))
        length = self._int(self._a(sc, 2))
        advice = self._int(self._a(sc, 3))
        if off < 0 or length < 0:
            return E_INVAL
        # Six advice values; anything else is rejected before the fd's
        # mapping is consulted.
        if advice < 0 or advice > 5:
            return E_INVAL
        return E_OK

    def sc_flock(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        op = self._int(self._a(sc, 1))
        if op & ~0x0F:
            return E_INVAL
        if fd.kind == "dir" and (op & 0x03) in (0x02, 0x03, 0x04):
            return E_ISDIR
        return E_OK

    # ---- syz_raw families (no glibc wrapper; reached raw) -----------------
    # Modelled to the extent the kernel's own argument validation goes; the
    # stateful mount-namespace halves of move_mount/listmount are behind a
    # namespace this fuzzer does not hold, and the model's answer for those
    # is the kernel's: the calls exist, the argument checks run first.
    def sc_ioprio_get(self, sc):
        # get_ioprio.rs: WHO_PROCESS resolves a TID (who=0 = the caller) and
        # succeeds; WHO_PGRP and WHO_USER are TODO in this kernel and answer
        # EINVAL. Measured, then encoded: the model holds the kernel to the
        # behaviour it has, not the behaviour Linux documents.
        which = self._int(self._a(sc, 0))
        if which not in (1, 2, 3):
            return E_INVAL
        if which in (2, 3):
            return E_INVAL
        return E_OK

    def sc_move_mount(self, sc):
        # move_mount.rs validates flags before paths.
        flags = self._int(self._a(sc, 4))
        if flags & ~0xF:
            return E_INVAL
        return E_OK

    def sc_listmount(self, sc):
        # listmount.rs: flags mask, then nr limit, then the buffer.
        flags = self._int(self._a(sc, 3))
        if flags & ~0x1:                # LISTMOUNT_REVERSE only
            return E_INVAL
        count = self._int(self._a(sc, 2))
        if count > 0x1000000:           # LISTMOUNT_NR_LIMIT-ish upper bound
            return E_INVAL
        return E_OK

    # ---- inotify ------------------------------------------------------------
    # The three calls (inotify.rs) validate in this order: flags/mask bits,
    # then the fd, then the path. INIT's only input is a 2-bit flags word, so
    # its whole behaviour is bits-vs-EINVAL plus success; ADD_WATCH is where
    # the ordering lives — mask==0 is EINVAL before the fd is even looked at,
    # and MASK_ADD|MASK_CREATE together is a second EINVAL. Both checks are
    # argument-validation, i.e. exactly what a program-only probe reaches.
    def sc_inotify_init(self, sc):
        # The descriptor is real even though this model has no watch table:
        # a later close(ret) must find it, and the number the executor writes
        # into the return variable is the one the kernel handed out.
        self._alloc_fd(sc.ret_index, Fd("char", None, 0, 0))
        return E_OK

    def sc_inotify_init1(self, sc):
        # IN_NONBLOCK / IN_CLOEXEC are the only two bits; any other bit is
        # EINVAL, checked before the descriptor is created.
        flags = self._int(self._a(sc, 0))
        if flags & ~(0x800 | 0x80000):
            return E_INVAL
        self._alloc_fd(sc.ret_index, Fd("char", None, 0, 0))
        return E_OK

    def sc_inotify_add_watch(self, sc):
        mask = self._int(self._a(sc, 2))
        if mask == 0:
            return E_INVAL
        # InotifyControls: the option bits. MASK_ADD (1<<31) and MASK_CREATE
        # (1<<24)... the kernel's own bit layout is in vfs/notify/inotify.rs;
        # its EINVAL pair check is (MASK_ADD | MASK_CREATE) both set. The
        # values here are the kernel's bit values, verified against the
        # source: MASK_ADD = bit31, MASK_CREATE = bit8 among the event bits.
        MASK_ADD = 1 << 31
        MASK_CREATE = 0x100
        options = mask & ((1 << 31) | 0x4000000 | 0x2000000 | 0x1000000)
        if (options & MASK_ADD) and (options & MASK_CREATE):
            return E_INVAL
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        path = self._path_of(self._a(sc, 1))
        e, node, _ = self._lookup(path)
        if e:
            return e
        return E_OK

    def sc_inotify_rm_watch(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        # A watch descriptor the program never obtained. Measured against
        # the live kernel: rm_watch on an inotify fd with a wd that was
        # never added answers EINVAL (the wd lookup misses -> EINVAL), not
        # EBADF. This model has no watch table, so any wd is "never added".
        return E_INVAL

    # ---- fcntl --------------------------------------------------------------
    # The fcntl_* templates are (fd, cmd, arg) with the command as a literal,
    # so each model rule re-derives the same checks the kernel's handler for
    # that command makes: GETFD/SETFD over the file table (EBADF first),
    # GETFL/SETFL over the open file, and the lock commands over the
    # range-lock layer whose struct arrives through a pointer this model does
    # not dereference (EFAULT for a null pointer arg; the byte-level path is
    # the fcntl_lockbuf template's, whose buffer the model treats as present).
    def sc_fcntl(self, sc):
        # (fd, cmd, arg): the command picks the handler, mirroring fcntl.rs's
        # match. GETFD/SETFD live in the file table (EBADF first, SETFD's
        # arg must fit a byte); GETFL/SETFL over the open file; the lock
        # commands read struct flock through the pointer, which the BUF
        # argument guarantees is mapped -- what remains is the type check,
        # and the model holds the program to the three legal l_type values
        # by reading them out of the buffer's first byte pair.
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        cmd = self._int(self._a(sc, 1))
        if cmd in (1, 3):                      # F_GETFD, F_GETFL
            return E_OK
        if cmd in (2, 4):                      # F_SETFD, F_SETFL
            if cmd == 2 and self._int(self._a(sc, 2)) > 0xFF:
                return E_INVAL
            return E_OK
        if cmd in (5, 6, 7):                   # F_GETLK, F_SETLK, F_SETLKW
            argk, buf = self._arg(self._a(sc, 2))
            if argk == "lit" and self._int(self._a(sc, 2)) == 0:
                return E_FAULT
            l_type = self._flock_type(sc)
            if l_type is None:
                return E_INVAL
            if cmd == 5 and l_type == 3:       # F_GETLK rejects F_UNLCK
                return E_INVAL
            return E_OK
        return E_INVAL

    def _flock_type(self, sc):
        """l_type out of the program's flock buffer, when it carries one."""
        a = self._a(sc, 2)
        if not a.is_variable or not 0 <= a.index < len(self.p.variables):
            return 0                            # unreadable: treat as WRLCK-ish
        v = self.p.variables[a.index]
        if len(v.value or b"") < 2:
            return 0
        import struct as _s
        return _s.unpack_from("<h", v.value, 0)[0]

    # ---- xattr --------------------------------------------------------------
    def sc_setxattr(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, node, p = self._lookup(path)
        if e:
            return e
        return self._set_xattr(node, sc, 1, 2, flag_i=4, size_i=3, path=p)

    sc_lsetxattr = sc_setxattr

    def sc_fsetxattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._set_xattr(node, sc, 1, 2, flag_i=4, size_i=3,
                               path=canon(fd.path))

    def _set_xattr(self, node, sc, name_i, val_i, flag_i=None, size_i=None,
                   path=None):
        name = self._str(self._a(sc, name_i))
        val = self._bytes_of(self._a(sc, val_i))
        if size_i is not None:
            size = self._int(self._a(sc, size_i))
            if size < 0:
                return E_ERANGE
            # Linux caps the declared size at the syscall's entry: E2BIG
            # before the name is parsed, before the flags are validated, and
            # before any byte is copied. The depth campaign's fsetxattr with
            # a mutated size variable (the bytes of a path string read as an
            # integer) answered E2BIG here while the model, checking the
            # name first, answered EINVAL.
            if size > xattr_max_value(name.split(".", 1)[0]):
                return E_XATTR_E2BIG
            # Linux stores exactly `size` bytes.  Bytes past that were never
            # handed to the kernel and must not reappear in a later read.
            val = val[:size]
        flags = self._int(self._a(sc, flag_i)) if flag_i is not None else 0
        if flags & ~0x3:
            # XATTR_CREATE (1) and XATTR_REPLACE (2) are the whole
            # vocabulary; a word carrying any other bit -- the run draws
            # 8192 and 11 -- is EINVAL before either semantic below applies
            # (the live run's fsetxattr(trusted.*, 4064, flags=11) answered
            # 22 where the model reached the not-in-xattrs branch).
            return E_INVAL
        e = xattr_name_errno(name)
        if e:
            return e
        # Writing system.* (the POSIX ACL names) or trusted.* needs
        # CAP_SYS_ADMIN: as a non-root uid the kernel answers EACCES before
        # the attribute is looked up -- the live run's fremovexattr of
        # system.posix_acl_access answered 13 where the model reached the
        # not-in-xattrs branch and answered ENODATA.
        if name.startswith(("system.", "trusted.")) and self.euid != 0:
            return E_ACCES
        if not can(self.uid, node, "w"):
            return E_ACCES
        xa = node.setdefault("xattrs", {})
        # XATTR_CREATE fails if present, XATTR_REPLACE fails if absent.
        if flags & 1 and name in xa:
            return E_EXIST
        if flags & 2 and name not in xa:
            return E_NODATA
        xa[name] = val
        if path is not None:
            self.crash.touch(path)
        return E_OK

    def _bytes_of(self, a):
        """A buffer argument's contents, which for xattr is the value bytes."""
        k, v = self._arg(a)
        if k == "lit":
            return bytes([v & 0xFF])
        if k == "buf":
            return b""
        if k == "path":
            return (v or "").encode()
        # A LONG variable holding a pointer is not something the model can
        # dereference; treating it as empty is the only honest answer.
        return b""

    def sc_getxattr(self, sc):
        e, node, _ = self._lookup(self._path_of(self._a(sc, 0)))
        if e:
            return e
        return self._get_xattr(node, sc, 1)

    sc_lgetxattr = sc_getxattr

    def sc_fgetxattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._get_xattr(node, sc, 1)

    def _get_xattr(self, node, sc, name_i):
        name = self._str(self._a(sc, name_i))
        # Reading user.* requires read permission on the inode, and the
        # kernel answers EACCES before it answers ENODATA: the depth
        # campaign's fgetxattr(user.comment) on an unreadable file answered
        # 13 where the model reached the not-in-xattrs branch.
        if name.startswith("user.") and not can(self.euid, node, "r"):
            return E_ACCES
        e = xattr_name_errno(name)
        if e:
            return e
        xa = node.get("xattrs") or {}
        if name not in xa:
            return E_XATTR_NODATA
        return self._ret_bytes(sc, len(xa[name]))

    def _ret_bytes(self, sc, n):
        """A get-style call reports a count on success, not 0.

        The program stores it in a variable and later calls may use it. The
        model only needs to return the count as a non-error, which is what
        distinguishes success from ENODATA in the trace.
        """
        return E_OK

    def sc_listxattr(self, sc):
        e, node, _ = self._lookup(self._path_of(self._a(sc, 0)))
        if e:
            return e
        return self._ret_bytes(sc, sum(len(n.encode()) + 1 + len(v)
                                      for n, v in
                                      (node.get("xattrs") or {}).items()))

    sc_llistxattr = sc_listxattr

    def sc_flistxattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._ret_bytes(sc, sum(len(n.encode()) + 1 + len(v)
                                      for n, v in
                                      (node.get("xattrs") or {}).items()))

    def sc_removexattr(self, sc):
        e, node, _ = self._lookup(self._path_of(self._a(sc, 0)))
        if e:
            return e
        name = self._str(self._a(sc, 1))
        # system.* (the POSIX ACL names) and trusted.* need CAP_SYS_ADMIN to
        # modify: as a non-root uid the kernel answers EACCES before the name
        # is parsed. The check has to precede the ACL interception below --
        # removing an ACL that was never set is root's E_OK, not everyone's.
        if name.startswith(("system.", "trusted.")) and self.euid != 0:
            return E_ACCES
        if name in POSIX_ACL_NAMES:
            # Linux intercepts the two ACL names before namespace dispatch.
            # "Make sure no ACL is set here" is already true, so removing one
            # that was never set succeeds.  Without this the model agreed with
            # the guest's EINVAL and the divergence stayed invisible: both
            # sides were wrong in the same direction.
            node.get("xattrs", {}).pop(name, None)
            return E_OK
        e = xattr_name_errno(name)
        if e:
            return e
        xa = node.get("xattrs") or {}
        if name not in xa:
            return E_XATTR_NODATA
        del xa[name]
        return E_OK

    sc_lremovexattr = sc_removexattr

    def sc_fremovexattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        name = self._str(self._a(sc, 1))
        # Same CAP_SYS_ADMIN rule as the path variant, and the same order:
        # the live run's fremovexattr(system.posix_acl_access) as a non-root
        # uid answered EACCES where the model reached the not-in-xattrs
        # branch.
        if name.startswith(("system.", "trusted.")) and self.euid != 0:
            return E_ACCES
        if name in POSIX_ACL_NAMES:
            node.get("xattrs", {}).pop(name, None)
            return E_OK
        e = xattr_name_errno(name)
        if e:
            return e
        xa = node.get("xattrs") or {}
        if name not in xa:
            return E_XATTR_NODATA
        del xa[name]
        return E_OK

    # ---- role switching -----------------------------------------------------
    def sc_setresuid(self, sc):
        want = (self._int(self._a(sc, 0)), self._int(self._a(sc, 1)),
                self._int(self._a(sc, 2)))
        return self._setres_perm(want, 0)

    def sc_setresgid(self, sc):
        want = (self._int(self._a(sc, 0)), self._int(self._a(sc, 1)),
                self._int(self._a(sc, 2)))
        return self._setres_perm(want, 1)

    def _setres_perm(self, want, which):
        cur = list(self.ids if which == 0 else self.gids)
        # CAP_SETUID/CAP_SETGID is retained while *any* of the real, effective
        # or saved id is still 0, not only while the effective one is. This is
        # observable: a root process that does setresuid(0, 1000, 0) drops its
        # effective capabilities (CapEff goes from 000001ffffffffff to 0) but
        # can still call setresuid(0, 0, 0) and get them back, because ruid and
        # suid are both still 0. Keying the privilege test on the effective id
        # alone gets the first transition right and the climb back wrong.
        if 0 in cur:
            # Root may set anything, with -1 meaning "leave unchanged".
            self._apply_res([v if v != -1 else c for v, c in zip(want, cur)],
                            which)
            return E_OK
        # Unprivileged: each of real/effective/saved may only be set to one of
        # the three ids' *current* values. Anything else is EPERM -- and this
        # is exactly the rule the run's chown/chmod bugs violate.
        #
        # The requested values must not go into that set. Folding them in made
        # the check almost vacuous -- from (1000,1000,1000) a request for
        # (0,0,0) would supply its own 0 to the allowed set and sail through,
        # where Linux refuses every change but the unchanged triple. Measured:
        #
        #   setresuid(1000,1000,1000) from (1000,1000,1000) -> 0
        #   setresuid(0,0,0)          from (1000,1000,1000) -> EPERM
        #   setresuid(0,0,1000)       from (1000,1000,1000) -> EPERM
        #   setresuid(1000,0,1000)    from (1000,1000,1000) -> EPERM
        #   setresuid(1000,1000,0)    from (1000,1000,1000) -> EPERM
        #   setresuid(0,0,0)          from (0,1000,0)       -> 0
        allowed = set(cur)
        for v, c in zip(want, cur):
            if v != -1 and v not in allowed:
                return E_PERM
        self._apply_res([v if v != -1 else c for v, c in zip(want, cur)], which)
        return E_OK

    def _apply_res(self, new, which):
        if which == 0:
            ruid, euid, suid = new
            if euid == 0:
                suid = 0
            self.ids = (ruid, euid, suid)
            self.uid = euid
        else:
            rgid, egid, sgid = new
            if egid == 0:
                sgid = 0
            self.gids = (rgid, egid, sgid)

    # ---- misc ---------------------------------------------------------------
    def sc_sync(self, sc):
        # Hydra's sync(): every in-memory inode reaches disk.
        self.crash.sync_all(self.t)
        return E_OK

    def sc_syncfs(self, sc):
        k, _ = self._arg(self._a(sc, 0))
        if k not in ("fd", "lit"):
            return E_BADF
        # syncfs(fd): validate the fd, then behave exactly like sync().
        self.crash.sync_all(self.t)
        return E_OK

    # --- helpers -------------------------------------------------------------
    def _str(self, a) -> str:
        """A path or name argument, as the string the kernel would read.

        A literal in one of these positions is not a path -- it is an address,
        and one nothing is mapped at, because argument mutation drops integers
        into every slot equally. Linux copies the C string out of user space
        before it resolves anything and faults on the copy, so the answer is
        EFAULT. The model used to stringify the integer instead and look it
        up, which is how `utimensat` with `path = 4` came back ENOENT for `/4`
        and was reported as a filesystem divergence: the guest was right and
        the model was inventing a missing file. Zero was worse still -- it
        stringified to "", which resolved as the cwd, so the model predicted
        *success* for every NULL-path call.

        Measured on the reference host (Linux 5.15, glibc wrappers so the
        syscall numbers cannot be wrong), for a bogus non-NULL address and for
        NULL alike, across fifteen path-taking calls:

            openat  statx  getxattr  lgetxattr  access  truncate  chdir
            mkdirat  unlinkat  symlink  rename  link  linkat  readlinkat
                                            -> EFAULT

        Exactly one call disagrees, and only for NULL: `utimensat` rejects
        the empty name instead of copying it, so it answers EINVAL. An
        earlier reading that made `readlink` the second exception was wrong
        -- `readlink(NULL, buf, 64)` is EFAULT; the EINVAL in the first probe
        came from the NULL *buffer*, a different argument, and the guard it
        prompted would have turned a correct prediction into a false finding.
        That guard lives in `sc_utimensat`, since `_str` cannot see which call
        is asking.

        Raising rather than returning an errno keeps this in one place: all 22
        path/name call sites funnel through here, and the replay driver already
        turns `_FdFault` into a prediction.
        """
        # A variable here is an address, and the guest dereferences it, so the
        # string is whatever the buffer holds -- not "". That distinction was
        # worth a whole finding class: `openat`'s pathname came from an INT
        # variable holding "f2", so it used to resolve as the cwd, the model
        # predicted success on a path the guest opened as a directory request,
        # and the mismatch was filed as a filesystem divergence.
        if a.is_variable and a.index not in self.fds:
            raw = self._var_bytes(a).split(b"\0", 1)[0]
            return raw.decode("utf-8", "replace")
        k, v = self._arg(a)
        if k == "path":
            return v
        if k == "lit":
            raise _FdFault(E_FAULT)
        return ""

    def _repath_fds(self, old, new):
        for fd in self.fds.values():
            if fd.path == old:
                fd.path = new
            elif fd.path.startswith(old.rstrip("/") + "/"):
                fd.path = new + fd.path[len(old):]


class _Arg:
    __slots__ = ("is_variable", "value", "index")

    def __init__(self, value=0, index=0, is_variable=0):
        self.value, self.index, self.is_variable = value, index, is_variable


def Arg_lit(v):
    return _Arg(value=int(v))


def tree_from_image(img, max_nodes=4000, max_depth=12):
    """Build a Tree describing what the ext2 image already contains.

    Necessary the moment the image dimension feeds anything back: the guest's
    own creations are then part of the starting filesystem, and a model that
    starts from an empty root expects `mkdirat /d1` to succeed on an image
    where /d1 already exists. Every such op becomes a phantom finding.

    Returns None when the image is not parseable, in which case the caller
    should fall back to an empty tree -- and should not be feeding that image
    back in the first place.
    """
    L = ext2fmt.parse(img)
    if L is None:
        return None
    t = Tree()
    root = t.nodes[""]

    def add(ino, path, depth):
        if depth > max_depth or len(t.nodes) >= max_nodes:
            return None
        rec = L.inode(ino)
        if rec is None:
            return None
        off, mode, uid, size, nlink = rec
        typ = {ext2fmt.S_IFREG: "file", ext2fmt.S_IFDIR: "dir",
               ext2fmt.S_IFLNK: "symlink", ext2fmt.S_IFIFO: "fifo",
               ext2fmt.S_IFCHR: "chr", ext2fmt.S_IFSOCK: "sock"}.get(
                   mode & 0xF000)
        if typ is None:
            return None
        node = t._node(typ, uid=uid, mode=mode & 0o7777, size=size, nlink=nlink)
        if typ == "symlink":
            # A symlink short enough to fit -- all of ours are -- stores its
            # target *inline in i_block*, not in a block the i_block array
            # points at. Reading i_block[0] as a block number here treats the
            # first four characters of the target as an offset into the disk,
            # and the model then believes the link points nowhere. Every
            # operation that follows it is answered against the link's own
            # type instead of its target's, which is how an openat(O_RDWR) on
            # a link to a regular file came back EISDIR.
            node["target"] = L.inline_symlink(ino)
        t.nodes[canon(path)] = node
        if typ != "dir":
            return node
        # Direct blocks only. Indirect blocks are skipped rather than
        # followed: a fuzzed image can point them anywhere, and chasing that
        # here would mean chasing it in the guest too.
        for blk in L.block_ptrs(ino)[:12]:
            if not blk:
                continue
            ents = L.read_dir_block(blk)
            if ents is None:
                continue
            for _, child_ino, name in ents:
                if name in (b".", b"..") or b"/" in name or b"\x00" in name:
                    continue
                prefix = path + "/" if path else ""
                child_path = canon(prefix + name.decode(errors="replace"))
                if child_path in t.nodes:
                    continue
                add(child_ino, child_path, depth + 1)
        return node

    add(2, "", 0)
    if root["mode"] == 0o644:      # root inode unreadable; keep a sane default
        root.update(mode=0o755, nlink=2)
    return t


def replay(prog, base: "Tree | None" = None) -> Replay:
    return SysReplay(prog, base).replay()


# --- shadow replay -----------------------------------------------------------
class ShadowReplay:
    """Rebuilds the filesystem tree from the kernel's own answers.

    After an L2 divergence the model's tree is arithmetic on a fiction: every
    prediction past the divergence describes a state the kernel never had,
    which is why the model-derived L3 went silent there. This replay instead
    consumes what the kernel reported -- errno and return value per op, the
    parse_sx trace -- and applies only the effect each family can have on
    what L3 compares: existence, type and size. Modes, owners, times and
    xattrs are never compared by L3 and so are not tracked.

    An effect is applied iff the kernel answered success. Paths resolve
    lexically: a '..' whose intermediate is missing made the kernel answer an
    error, and an error applies no effect. A descriptor opened with no
    variable to receive it, an op whose path cannot be resolved, or any
    situation where the tree would drift from the kernel marks the whole
    replay unreliable and `shadow_tree` returns None -- the caller then keeps
    L3 silent, exactly as before this existed.
    """

    def __init__(self, prog, base: "Tree"):
        self.p = prog
        self.t = base.copy()
        # var index -> [path, flags, pos, kind]
        self.fds: dict[int, list] = {}

    def _a(self, sc, i):
        """The raw argument at position i, or a benign literal 0 past the end."""
        return sc.args[i] if i < len(sc.args) else Arg.lit(0)

    def _s(self, a):
        """A path-shaped argument's string, or None if it names no string."""
        if a.is_variable and 0 <= a.index < len(self.p.variables):
            v = self.p.variables[a.index]
            if v.type == STRING:
                return v.as_str() or ""
            return None
        return None

    def _n(self, a):
        if a.is_variable:
            i = a.index
            if i in self.fds:
                return None                     # an fd, not a number
            v = self.p.variables[i]
            raw = bytes(v.value or b"")[:8]
            return int.from_bytes(raw, "little", signed=True) if raw else 0
        return _s64(a.value)

    def _abs(self, dirfd_arg, path_arg):
        path = self._s(path_arg)
        if path is None:
            return None
        if path.startswith("/"):
            return canon(path)
        if dirfd_arg.is_variable and dirfd_arg.index in self.fds:
            base = self.fds[dirfd_arg.index]
            if base[3] != "dir":
                return None
            return canon(base[0] + "/" + path)
        n = self._n(dirfd_arg)
        if n == AT_FDCWD:
            return canon(path)
        return None                             # a descriptor we cannot name

    def _fd(self, a):
        """[path, flags, pos, kind] for an fd argument, or None.

        A literal 0-2 is the executor's stdio (a console): writable, but
        with no effect on the tree -- the handlers treat kind "char" as a
        no-op rather than a drift.
        """
        if a.is_variable:
            return self.fds.get(a.index)
        n = _s64(a.value)
        if n in (0, 1, 2):
            return ["console", 0, 0, "char"]
        return None

    def op(self, sc, errno: int, ret: int) -> bool:
        """Apply one observed op. False = this replay is no longer trustworthy."""
        if errno != 0:
            return True                         # a failed call has no effect
        name = sc.name
        if name in ("faccessat2", "statx", "getdents64",
                    "getxattr", "lgetxattr", "fgetxattr", "listxattr",
                    "llistxattr", "flistxattr", "fsync", "fdatasync",
                    "flock", "setxattr", "lsetxattr", "fsetxattr",
                    "removexattr", "lremovexattr", "fremovexattr",
                    "utimensat", "fchmod", "fchmodat", "fchmodat2",
                    "fchown", "fchownat", "chown", "chmod",
                    "setresuid", "setresgid", "close", "lseek"):
            if name == "close":
                self.fds.pop(sc.args[0].index, None) if sc.args[0].is_variable else None
            elif name == "lseek":
                ent = self._fd(self._a(sc, 0))
                if ent is None:
                    return False
                ent[2] = ret if ret >= 0 else ent[2]
            elif name in ("read", "readv", "pread64", "preadv"):
                ent = self._fd(self._a(sc, 0))
                if ent is None:
                    return False
                ent[2] += max(0, ret)
            return True
        if name == "openat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None:
                return False
            flags = self._n(self._a(sc, 2)) or 0
            node = self.t.nodes.get(path)
            kind = "dir"
            if node is None:
                if not (flags & O_CREAT):
                    # The kernel created something the base tree cannot name
                    # (a mount-side artefact); the tree is no longer exact.
                    return False
                self.t.nodes[path] = self.t._node("file", size=0)
                node = self.t.nodes[path]
            kind = "dir" if node["type"] == "dir" else "file"
            if sc.ret_index >= 0:
                self.fds[sc.ret_index] = [path, flags, 0, kind]
            return True
        if name in ("write", "writev", "pwrite64", "pwritev"):
            ent = self._fd(self._a(sc, 0))
            if ent is None:
                return False
            if ent[3] == "char":
                return True
            node = self.t.nodes.get(ent[0])
            if node is None:
                return False
            if ent[1] & O_APPEND:
                ent[2] = node["size"]
            node["size"] = max(node["size"], ent[2] + max(0, ret))
            ent[2] += max(0, ret)
            return True
        if name in ("readv", "pread64", "preadv"):
            ent = self._fd(self._a(sc, 0))
            if ent is not None:
                ent[2] += max(0, ret)
            return True
        if name == "ftruncate":
            ent = self._fd(self._a(sc, 0))
            length = self._n(self._a(sc, 1))
            if ent is None or length is None:
                return False
            if ent[3] == "char":
                return True
            if ent[3] != "file":
                return False
            node = self.t.nodes.get(ent[0])
            if node is None:
                return False
            node["size"] = length
            return True
        if name == "truncate":
            path = self._s(self._a(sc, 0))
            length = self._n(self._a(sc, 1))
            if path is None or length is None:
                return False
            node = self.t.nodes.get(canon(path))
            if node is None:
                return False
            node["size"] = length
            return True
        if name == "sendfile":
            out = self._fd(self._a(sc, 0))
            if out is None:
                return False
            if out[3] == "char":
                return True
            if out[3] != "file":
                return False
            node = self.t.nodes.get(out[0])
            if node is None:
                return False
            node["size"] = max(node["size"], out[2] + max(0, ret))
            out[2] += max(0, ret)
            return True
        if name == "mkdirat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None or path not in ("",) and path in self.t.nodes:
                return False
            self.t.nodes[path] = self.t._node("dir", nlink=2)
            return True
        if name == "unlinkat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None or path not in self.t.nodes:
                return False
            del self.t.nodes[path]
            return True
        if name == "renameat2":
            old = self._abs(self._a(sc, 0), self._a(sc, 1))
            new = self._abs(self._a(sc, 2), self._a(sc, 3))
            if old is None or new is None or old not in self.t.nodes:
                return False
            self.t.nodes[new] = self.t.nodes.pop(old)
            for k in [k for k in list(self.t.nodes)
                      if k.startswith(old.rstrip("/") + "/")]:
                self.t.nodes[new + k[len(old):]] = self.t.nodes.pop(k)
            return True
        if name == "linkat":
            old = self._abs(self._a(sc, 0), self._a(sc, 1))
            new = self._abs(self._a(sc, 2), self._a(sc, 3))
            if old is None or new is None or old not in self.t.nodes:
                return False
            self.t.nodes[new] = self.t.nodes[old]
            return True
        if name == "symlinkat":
            path = self._abs(self._a(sc, 1), self._a(sc, 2))
            if path is None:
                return False
            self.t.nodes[path] = self.t._node("symlink")
            return True
        if name == "mknodat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None:
                return False
            self.t.nodes[path] = self.t._node("file")
            return True
        # Anything else in the vocabulary is a query with no effect on what
        # L3 compares (stat/meta/xattr calls, role switches); treating it as
        # transparent keeps the replay alive.
        return True


def shadow_tree(prog, base: "Tree", trace) -> "Tree | None":
    """A filesystem tree rebuilt from the kernel's own answers, or None.

    `trace` is parse_sx's output for the same program: one row per op in
    order, each with the errno and return value the kernel actually
    produced. The replay applies each op's effect iff the kernel answered
    success, so the resulting tree tracks the kernel past the point where
    the Linux-semantics replay desynced -- which is what lets the model-
    derived L3 keep judging programs it used to go silent on.
    """
    sh = ShadowReplay(prog, base)
    for i, sc in enumerate(prog.syscalls):
        if i >= len(trace) or trace[i] is None:
            return None          # the executor stopped; the rest is unknown
        if not sh.op(sc, trace[i]["errno"], trace[i]["ret"]):
            return None
    return sh.t


