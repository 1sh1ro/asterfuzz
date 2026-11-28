"""POSIX permission arithmetic shared by every path-taking handler."""


# The owner, group and other bit of each permission, per bit. The three
# classes are not evenly spaced: read is 0o400/0o040/0o004, write is
# 0o200/0o020/0o002, execute is 0o100/0o010/0o001.
_CLASS_BITS = {
    "r": (0o400, 0o040, 0o004),
    "w": (0o200, 0o020, 0o002),
    "x": (0o100, 0o010, 0o001),
}


def can(uid: int, node: dict, bit: str, gid: int = -1) -> bool:
    """POSIX mode-bit permission check (owner/group/other).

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

    The group class was skipped entirely: a caller who was not the owner
    was treated as "other", whatever their group was.  The seed image has a
    0775 directory owned by uid 1000, group 0, and the guest's programs run
    as a uid in group 0 -- so Linux used the group bits and allowed the
    removal, while the model read the "other" bits and refused it.  The
    group bits are consulted when the caller's group matches the file's,
    and the caller's group has to be passed in for that to be decidable.
    """
    if uid == 0:
        return not (bit == "x" and node["type"] == "file") or \
            bool(node["mode"] & 0o111)
    # The three classes are named per bit rather than derived by shifting:
    # the execute bit's classes are 0o100, 0o010 and 0o001, which are not
    # the read bit's 0o400, 0o040 and 0o004 shifted down by two.
    owner, group, other = _CLASS_BITS[bit]
    if node["uid"] == uid:
        return bool(node["mode"] & owner)
    if gid >= 0 and node["gid"] == gid:
        return bool(node["mode"] & group)
    return bool(node["mode"] & other)


def sticky_blocks(uid: int, dir_node: dict, child: dict) -> bool:
    if not (dir_node["mode"] & 0o1000):
        return False
    return not (uid == 0 or uid == dir_node["uid"] or uid == child["uid"])


