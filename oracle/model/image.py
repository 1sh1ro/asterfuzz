"""Reading an ext2 image into the model's Tree, and argument adaptation."""

from .. import ext2fmt
from .paths import canon
from .tree import Tree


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
    # Inode number -> the node every path naming that inode shares.
    by_ino: dict[int, dict] = {}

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
        # The group is a separate word from the owner, and the permission
        # check needs it: a caller who does not own the file is allowed
        # in if their group matches and the group bits say so. Reading
        # the owner twice put every file in group 0, which is a group no
        # program runs in.
        gid = L.inode_gid(ino)
        if gid is None:
            gid = 0
        # One inode, one object.
        #
        # A hard link is another *name* for the same inode, so the paths
        # that share an inode have to share one node: a chmod through any
        # of them changes the mode of all of them, and an unlink of one
        # leaves the others alone.
        #
        # The model used to give every path its own node, and the guest's
        # answer disagreed: `fchmodat2("d2/sub/alias", 0111)` changed the
        # mode of all six names of that inode in the guest, and of one of
        # them in the model. The L3 metadata check then reported the other
        # five as drift -- "mode rw-r--r-- -> --------x" on paths the
        # program had never mentioned -- which is the program being blamed
        # for the guest's correct behaviour.
        node = by_ino.get(ino)
        if node is None:
            node = t._node(typ, uid=uid, gid=gid, mode=mode & 0o7777,
                           size=size, nlink=nlink)
            by_ino[ino] = node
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

